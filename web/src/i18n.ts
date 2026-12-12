export type Lang = 'vi' | 'en';

const STORAGE_KEY = 'eb_lang';

export function loadSavedLang(): Lang {
  try {
    const val = window.localStorage.getItem(STORAGE_KEY);
    return val === 'en' ? 'en' : 'vi';
  } catch {
    return 'vi';
  }
}

export function saveLang(lang: Lang): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // ignore storage errors in restricted contexts
  }
}

const DICT = {
  vi: {
    brand: 'EmailBridge · Bảng Duyệt CEO',
    tabReview: '1. Hàng Đợi Duyệt AI',
    tabDrafts: '2. Hàng Đợi Nháp AI',
    tabAudit: '3. Nhật Ký AI',
    tabSenders: '4. Người Gửi & Kết Nối',
    connectGmail: '+ Kết nối Gmail',
    logout: 'Đăng xuất',
    fullInboxToggleShow: '🔍 Mở bộ lọc Hòm Thư Hợp Nhất',
    fullInboxToggleHide: '▲ Thu gọn bộ lọc Hòm Thư Hợp Nhất',
    approveSend: 'Duyệt & Gửi',
    sentSuccessPrefix: 'Đã gửi thành công',
    dismissBtn: 'Loại bỏ nháp',
    batchDismissBtn: 'Batch Dismiss',
    saveLocalBtn: 'Lưu Nháp Cục Bộ',
    approveTriage: 'Duyệt phân loại',
    rejectTriage: 'Từ chối',
    feedbackPlaceholder: 'Ghi chú phản hồi cho AI (tuỳ chọn)...',
  },
  en: {
    brand: 'EmailBridge · CEO Review Cockpit',
    tabReview: '1. AI Review Queue',
    tabDrafts: '2. AI Draft Queue',
    tabAudit: '3. AI Audit & Activity',
    tabSenders: '4. Senders & Settings',
    connectGmail: '+ Connect Gmail',
    logout: 'Sign out',
    fullInboxToggleShow: '🔍 Show Full-Inbox Filters',
    fullInboxToggleHide: '▲ Hide Full-Inbox Filters',
    approveSend: 'Approve & Send',
    sentSuccessPrefix: 'Sent successfully',
    dismissBtn: 'Dismiss Draft',
    batchDismissBtn: 'Batch Dismiss',
    saveLocalBtn: 'Save Local Draft',
    approveTriage: 'Approve Triage',
    rejectTriage: 'Reject',
    feedbackPlaceholder: 'Feedback note for AI (optional)...',
  },
} as const;

export function t(lang: Lang): (typeof DICT)[Lang] {
  return DICT[lang];
}
