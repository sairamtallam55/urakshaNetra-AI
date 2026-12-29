// Validation constraints mirrored verbatim from firebase-blueprint.json & firestore.rules.
export const ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
export const MAX_ID_LENGTH = 128;
export const MAX_FULL_NAME_LENGTH = 120;
export const MAX_EMAIL_LENGTH = 200;
export const MAX_CONTENT_MASKED_LENGTH = 8000;
export const MAX_EXPLANATION_LENGTH = 4000;
export const MAX_FEEDBACK_NOTE_LENGTH = 500;
export const MAX_KB_TITLE_LENGTH = 200;
export const MAX_KB_CONTENT_LENGTH = 4000;
export const MAX_KB_SOURCE_LENGTH = 160;
export const MAX_RECOMMENDATIONS = 12;
export const MAX_PHRASES = 20;
export const MAX_URLS = 20;
export const ADMIN_BOOTSTRAP_EMAIL = 'sairamtallam55@gmail.com';

export function isValidFirestoreId(id: string): boolean {
  return id.length >= 1 && id.length <= MAX_ID_LENGTH && ID_PATTERN.test(id);
}

export function truncate(str: string, maxLen: number): string {
  if (!str) return '';
  return str.length <= maxLen ? str : str.slice(0, maxLen);
}
