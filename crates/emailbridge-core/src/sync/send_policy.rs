use crate::domain::types::{
    validate_no_bcc, AppError, ApproveSendReq, DraftApprovalDto, DraftStatus, KillSwitchMode,
    NewPolicyAuditAttempt, PolicyAuditStatus, PolicyEligibilityDto, PolicyExecutionContext,
    PolicySendReq, SendPolicyRoute, SendPolicyRuleDto, SendPolicyRuleKind, SendReceiptDto,
};
use crate::storage::{DbWriteCommand, DbWriterHandle, StorageReader};
use crate::sync::draft_approval::DraftApprovalEngine;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

pub const ACCOUNT_POLICY_MAX_PER_HOUR: usize = 30;
pub const CHAT_CONFIRM_MAX_PER_HOUR: usize = 5;
pub const CHAT_CONFIRM_COOLDOWN_SECS: i64 = 3;

/// Parses a single recipient strictly to `(email_lower, domain_lower)`, rejecting
/// display-name spoofing (`"ceo@vip.com" <attacker@evil.com>`), commas/semicolons, and CRLF.
pub fn parse_strict_rfc5322_addr(raw: &str) -> Result<(String, String), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0', ',', ';']) {
        return Err(AppError::Validation(format!(
            "invalid recipient address: '{raw}'"
        )));
    }

    let addr_part = if let Some(lt) = trimmed.find('<') {
        let display = &trimmed[..lt];
        if display.contains(['<', '>', '@']) {
            return Err(AppError::Validation(format!(
                "display name spoofing rejected: '{raw}'"
            )));
        }
        let rest = &trimmed[lt + 1..];
        let gt = rest.find('>').ok_or_else(|| {
            AppError::Validation(format!("unclosed angle bracket in recipient: '{raw}'"))
        })?;
        if !rest[gt + 1..].trim().is_empty() {
            return Err(AppError::Validation(format!(
                "trailing characters after recipient angle bracket: '{raw}'"
            )));
        }
        rest[..gt].trim()
    } else {
        if trimmed.contains('>') {
            return Err(AppError::Validation(format!(
                "unexpected '>' in recipient: '{raw}'"
            )));
        }
        trimmed
    };

    if addr_part.contains(char::is_whitespace) {
        return Err(AppError::Validation(format!(
            "whitespace inside email address: '{raw}'"
        )));
    }

    let parts: Vec<&str> = addr_part.split('@').collect();
    if parts.len() != 2 {
        return Err(AppError::Validation(format!(
            "recipient must contain single '@': '{raw}'"
        )));
    }
    let local = parts[0].trim().to_ascii_lowercase();
    let domain = parts[1].trim().to_ascii_lowercase();
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(AppError::Validation(format!(
            "invalid email domain or local part: '{raw}'"
        )));
    }

    Ok((format!("{local}@{domain}"), domain))
}

fn collect_parsed_recipients(draft: &DraftApprovalDto) -> Result<Vec<(String, String)>, AppError> {
    let mut out = Vec::with_capacity(draft.to_addrs.len() + draft.cc_addrs.len());
    for raw in draft.to_addrs.iter().chain(draft.cc_addrs.iter()) {
        out.push(parse_strict_rfc5322_addr(raw)?);
    }
    Ok(out)
}

fn find_matching_whitelist_rule<'a>(
    email: &str,
    domain: &str,
    rules: &'a [SendPolicyRuleDto],
) -> Option<&'a SendPolicyRuleDto> {
    if let Some(exact) = rules
        .iter()
        .find(|r| r.enabled && r.rule_kind == SendPolicyRuleKind::WhitelistEmail && r.pattern_or_slug == email)
    {
        return Some(exact);
    }
    rules
        .iter()
        .find(|r| r.enabled && r.rule_kind == SendPolicyRuleKind::WhitelistDomain && r.pattern_or_slug == domain)
}

/// Evaluates and enforces 3-route automated send policies (`scheduled_profile`, `whitelist`, `chat_confirm_standard`).
pub struct SendPolicyEngine {
    reader: StorageReader,
    writer: DbWriterHandle,
    draft_engine: Arc<DraftApprovalEngine>,
    kill_switch_cache: Arc<AtomicU8>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl SendPolicyEngine {
    pub fn new(
        reader: StorageReader,
        writer: DbWriterHandle,
        draft_engine: Arc<DraftApprovalEngine>,
        kill_switch_cache: Arc<AtomicU8>,
    ) -> Self {
        Self::with_clock(
            reader,
            writer,
            draft_engine,
            kill_switch_cache,
            Arc::new(crate::sync::now_epoch_secs),
        )
    }

    pub fn with_clock(
        reader: StorageReader,
        writer: DbWriterHandle,
        draft_engine: Arc<DraftApprovalEngine>,
        kill_switch_cache: Arc<AtomicU8>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            reader,
            writer,
            draft_engine,
            kill_switch_cache,
            clock,
        }
    }

    fn kill_switch_mode(&self) -> KillSwitchMode {
        KillSwitchMode::from_u8(self.kill_switch_cache.load(Ordering::Acquire))
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn evaluate_eligibility_now(
        &self,
        draft: &DraftApprovalDto,
    ) -> Result<PolicyEligibilityDto, AppError> {
        self.evaluate_eligibility(draft, self.now())
    }

    pub fn evaluate_eligibility(
        &self,
        draft: &DraftApprovalDto,
        now_epoch: i64,
    ) -> Result<PolicyEligibilityDto, AppError> {
        let hour_ago = now_epoch - 3600;
        let used_hour =
            self.reader
                .count_policy_sends_since(&draft.account_id, None, None, hour_ago)?;
        let account_hourly_remaining = ACCOUNT_POLICY_MAX_PER_HOUR.saturating_sub(used_hour);

        let used_chat_hour = self.reader.count_policy_sends_since(
            &draft.account_id,
            Some(SendPolicyRoute::ChatConfirmStandard),
            None,
            hour_ago,
        )?;
        let chat_confirm_hourly_remaining = CHAT_CONFIRM_MAX_PER_HOUR
            .saturating_sub(used_chat_hour)
            .min(account_hourly_remaining);

        let rules = self.reader.list_send_policy_rules(Some(&draft.account_id), true)?;
        let mut matched_ids = BTreeSet::new();
        let mut unmatched = Vec::new();
        let mut parse_failed = false;

        match collect_parsed_recipients(draft) {
            Ok(recips) if !recips.is_empty() => {
                for (email, domain) in recips {
                    if let Some(rule) = find_matching_whitelist_rule(&email, &domain, &rules) {
                        matched_ids.insert(rule.rule_id.clone());
                    } else {
                        unmatched.push(email);
                    }
                }
            }
            _ => {
                parse_failed = true;
            }
        }

        let whitelist_eligible = !parse_failed
            && unmatched.is_empty()
            && !matched_ids.is_empty()
            && account_hourly_remaining > 0
            && draft.status == DraftStatus::PendingCeo;

        let chat_enabled = self.reader.get_chat_confirm_enabled()?;
        let age_secs = now_epoch - draft.updated_at;
        let chat_confirm_blocked_reason = if draft.status != DraftStatus::PendingCeo {
            Some("draft_not_pending_ceo".to_string())
        } else if !chat_enabled {
            Some("chat_confirm_disabled".to_string())
        } else if age_secs < CHAT_CONFIRM_COOLDOWN_SECS {
            Some(format!(
                "cooldown_active_{}s_remaining",
                CHAT_CONFIRM_COOLDOWN_SECS - age_secs
            ))
        } else if chat_confirm_hourly_remaining == 0 {
            Some("rate_limit_exhausted".to_string())
        } else {
            None
        };

        Ok(PolicyEligibilityDto {
            whitelist_eligible,
            matching_rule_ids: matched_ids.into_iter().collect(),
            unmatched_recipients: unmatched,
            chat_confirm_eligible: chat_confirm_blocked_reason.is_none(),
            chat_confirm_blocked_reason,
            account_hourly_remaining,
            chat_confirm_hourly_remaining,
        })
    }

    pub async fn execute_policy_send(
        &self,
        approval_id: &str,
        req: PolicySendReq,
        is_interactive_ai: bool,
    ) -> Result<SendReceiptDto, AppError> {
        let now = self.now();
        self.execute_policy_send_at(approval_id, req, is_interactive_ai, now)
            .await
    }

    pub async fn execute_policy_send_at(
        &self,
        approval_id: &str,
        req: PolicySendReq,
        is_interactive_ai: bool,
        now_epoch: i64,
    ) -> Result<SendReceiptDto, AppError> {
        if req.policy_route == SendPolicyRoute::CeoWeb {
            return Err(AppError::Forbidden(
                "ceo_web route must use CEO /approve-send endpoint".to_string(),
            ));
        }
        let ks = self.kill_switch_mode();
        if ks != KillSwitchMode::Normal {
            return Err(AppError::KillSwitchLocked(ks));
        }
        validate_no_bcc(&req.bcc, &req.bcc_addrs)?;

        if req.policy_route == SendPolicyRoute::ChatConfirmStandard && !is_interactive_ai {
            return Err(AppError::Forbidden(
                "non_interactive_denied: chat_confirm_standard requires AI_INTERACTIVE_TOKEN"
                    .to_string(),
            ));
        }

        let draft = self.reader.get_draft_approval(approval_id)?;
        if let Some(exp_sha) = req.expected_content_sha256.as_deref() {
            if exp_sha != draft.content_sha256.as_str() {
                return Err(AppError::Conflict(
                    "expected_content_sha256 mismatch; reload draft before sending".to_string(),
                ));
            }
        }
        if draft.status != DraftStatus::PendingCeo {
            return Err(AppError::Conflict(format!(
                "draft {} has status '{}', expected 'pending_ceo'",
                approval_id,
                draft.status.as_str()
            )));
        }

        let parsed_recips = collect_parsed_recipients(&draft)?;
        if parsed_recips.is_empty() {
            return Err(AppError::Validation(
                "draft must have at least one recipient".to_string(),
            ));
        }
        let recipient_emails: Vec<String> = parsed_recips.iter().map(|(e, _)| e.clone()).collect();

        let hour_ago = now_epoch - 3600;
        let day_ago = now_epoch - 86_400;
        let global_hour =
            self.reader
                .count_policy_sends_since(&draft.account_id, None, None, hour_ago)?;
        if global_hour >= ACCOUNT_POLICY_MAX_PER_HOUR {
            return Err(AppError::RateLimited {
                retry_after_secs: 300,
            });
        }

        let (rule_id_used, cycle_key_used, exec_ctx) = match req.policy_route {
            SendPolicyRoute::ScheduledProfile => {
                let rid = req
                    .rule_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::Validation(
                            "scheduled_profile requires non-empty rule_id".to_string(),
                        )
                    })?
                    .to_string();
                let ckey = req
                    .cycle_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::Validation(
                            "scheduled_profile requires non-empty cycle_key".to_string(),
                        )
                    })?
                    .to_string();
                let rule = self.reader.get_send_policy_rule(&rid)?;
                if !rule.enabled
                    || rule.account_id != draft.account_id
                    || rule.rule_kind != SendPolicyRuleKind::ScheduledProfile
                {
                    return Err(AppError::Forbidden(
                        "scheduled_profile rule is disabled or mismatched".to_string(),
                    ));
                }
                let mut locked_set = BTreeSet::new();
                for raw_l in &rule.locked_to {
                    let (em, _) = parse_strict_rfc5322_addr(raw_l)?;
                    locked_set.insert(em);
                }
                let draft_set: BTreeSet<String> = recipient_emails.iter().cloned().collect();
                if draft_set != locked_set {
                    let _ = self
                        .writer
                        .call(|reply| DbWriteCommand::InsertPolicyAuditAttempt {
                            attempt: NewPolicyAuditAttempt {
                                approval_id: approval_id.to_string(),
                                account_id: draft.account_id.clone(),
                                policy_route: SendPolicyRoute::ScheduledProfile,
                                rule_id: Some(rid.clone()),
                                cycle_key: Some(ckey.clone()),
                                content_sha256: draft.content_sha256.clone(),
                                execution_context: PolicyExecutionContext::ScheduledRunner,
                                recipients: recipient_emails.clone(),
                                status: PolicyAuditStatus::Denied,
                                created_at: now_epoch,
                            },
                            reply,
                        })
                        .await;
                    return Err(AppError::Forbidden(
                        "policy_requires_ceo_web: recipients do not match scheduled_profile locked_to"
                            .to_string(),
                    ));
                }
                let rule_hour = self.reader.count_policy_sends_since(
                    &draft.account_id,
                    None,
                    Some(&rid),
                    hour_ago,
                )?;
                let rule_day = self.reader.count_policy_sends_since(
                    &draft.account_id,
                    None,
                    Some(&rid),
                    day_ago,
                )?;
                if rule_hour >= rule.max_per_hour.max(0) as usize
                    || rule_day >= rule.max_per_day.max(0) as usize
                {
                    return Err(AppError::RateLimited {
                        retry_after_secs: 300,
                    });
                }
                (Some(rid), Some(ckey), PolicyExecutionContext::ScheduledRunner)
            }
            SendPolicyRoute::Whitelist => {
                let rules = self
                    .reader
                    .list_send_policy_rules(Some(&draft.account_id), true)?;
                let mut matched_rules: Vec<&SendPolicyRuleDto> = Vec::new();
                let mut denied = false;
                for (em, dom) in &parsed_recips {
                    if let Some(r) = find_matching_whitelist_rule(em, dom, &rules) {
                        matched_rules.push(r);
                    } else {
                        denied = true;
                        break;
                    }
                }
                if denied || matched_rules.is_empty() {
                    let _ = self
                        .writer
                        .call(|reply| DbWriteCommand::InsertPolicyAuditAttempt {
                            attempt: NewPolicyAuditAttempt {
                                approval_id: approval_id.to_string(),
                                account_id: draft.account_id.clone(),
                                policy_route: SendPolicyRoute::Whitelist,
                                rule_id: None,
                                cycle_key: None,
                                content_sha256: draft.content_sha256.clone(),
                                execution_context: PolicyExecutionContext::WhitelistAuto,
                                recipients: recipient_emails.clone(),
                                status: PolicyAuditStatus::Denied,
                                created_at: now_epoch,
                            },
                            reply,
                        })
                        .await;
                    return Err(AppError::Forbidden(
                        "policy_requires_ceo_web: recipient(s) outside enabled whitelist rules"
                            .to_string(),
                    ));
                }
                let primary_rule = matched_rules[0];
                let mut checked_ids = BTreeSet::new();
                for matched in &matched_rules {
                    if !checked_ids.insert(matched.rule_id.as_str()) {
                        continue;
                    }
                    let rule_hour = self.reader.count_policy_sends_since(
                        &draft.account_id,
                        None,
                        Some(&matched.rule_id),
                        hour_ago,
                    )?;
                    let rule_day = self.reader.count_policy_sends_since(
                        &draft.account_id,
                        None,
                        Some(&matched.rule_id),
                        day_ago,
                    )?;
                    if rule_hour >= matched.max_per_hour.max(0) as usize
                        || rule_day >= matched.max_per_day.max(0) as usize
                    {
                        return Err(AppError::RateLimited {
                            retry_after_secs: 300,
                        });
                    }
                }
                (
                    Some(primary_rule.rule_id.clone()),
                    None,
                    PolicyExecutionContext::WhitelistAuto,
                )
            }
            SendPolicyRoute::ChatConfirmStandard => {
                if !self.reader.get_chat_confirm_enabled()? {
                    return Err(AppError::Forbidden(
                        "chat_confirm_standard is disabled by CEO".to_string(),
                    ));
                }
                if req.expected_content_sha256.as_deref() != Some(draft.content_sha256.as_str()) {
                    return Err(AppError::Conflict(
                        "expected_content_sha256 mismatch; reload draft before sending".to_string(),
                    ));
                }
                if now_epoch - draft.updated_at < CHAT_CONFIRM_COOLDOWN_SECS {
                    return Err(AppError::Conflict(format!(
                        "chat_confirm_standard requires >= {}s cooling period after last draft edit",
                        CHAT_CONFIRM_COOLDOWN_SECS
                    )));
                }
                let chat_hour = self.reader.count_policy_sends_since(
                    &draft.account_id,
                    Some(SendPolicyRoute::ChatConfirmStandard),
                    None,
                    hour_ago,
                )?;
                if chat_hour >= CHAT_CONFIRM_MAX_PER_HOUR {
                    return Err(AppError::RateLimited {
                        retry_after_secs: 300,
                    });
                }
                (None, None, PolicyExecutionContext::InteractiveChat)
            }
            SendPolicyRoute::CeoWeb => unreachable!("handled above"),
        };

        let audit_id = self
            .writer
            .call(|reply| DbWriteCommand::InsertPolicyAuditAttempt {
                attempt: NewPolicyAuditAttempt {
                    approval_id: approval_id.to_string(),
                    account_id: draft.account_id.clone(),
                    policy_route: req.policy_route,
                    rule_id: rule_id_used,
                    cycle_key: cycle_key_used,
                    content_sha256: draft.content_sha256.clone(),
                    execution_context: exec_ctx,
                    recipients: recipient_emails,
                    status: PolicyAuditStatus::InFlight,
                    created_at: now_epoch,
                },
                reply,
            })
            .await?;

        let idem_key = req
            .idempotency_key
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("policy:{}:{}", req.policy_route.as_str(), uuid::Uuid::new_v4()));

        let send_req = ApproveSendReq {
            idempotency_key: idem_key,
            subject: None,
            to_addrs: None,
            cc_addrs: None,
            body_text: None,
            body_format: None,
            attachment_upload_ids: None,
            bcc: None,
            bcc_addrs: None,
            confirm_external_recipient: true,
        };

        match self
            .draft_engine
            .approve_and_send_at(approval_id, send_req, now_epoch)
            .await
        {
            Ok(receipt) => {
                let sent_msg_id = receipt.gmail_sent_msg_id.clone();
                let app_id = approval_id.to_string();
                let route = req.policy_route;
                self.writer
                    .call(|reply| DbWriteCommand::FinalizePolicyAuditStatus {
                        audit_id,
                        approval_id: app_id,
                        status: PolicyAuditStatus::Sent,
                        gmail_sent_msg_id: sent_msg_id,
                        draft_route: Some(route),
                        reply,
                    })
                    .await?;
                Ok(receipt)
            }
            Err(err) => {
                let fail_status = if matches!(
                    err,
                    AppError::Approval(_)
                        | AppError::Validation(_)
                        | AppError::Forbidden(_)
                        | AppError::Conflict(_)
                        | AppError::KillSwitchLocked(_)
                ) {
                    PolicyAuditStatus::Denied
                } else {
                    PolicyAuditStatus::Uncertain
                };
                let app_id = approval_id.to_string();
                let _ = self
                    .writer
                    .call(|reply| DbWriteCommand::FinalizePolicyAuditStatus {
                        audit_id,
                        approval_id: app_id,
                        status: fail_status,
                        gmail_sent_msg_id: None,
                        draft_route: None,
                        reply,
                    })
                    .await;
                Err(err)
            }
        }
    }
}
