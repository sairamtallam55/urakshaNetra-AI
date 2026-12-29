export interface ExtractedUrlInfo {
  raw: string;
  normalized: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hasIpHost: boolean;
  hasPunycode: boolean;
  hasAtSymbol: boolean;
  hasSuspiciousTld: boolean;
  hasExcessiveSubdomains: boolean;
  hasEncodedBypass: boolean;
  hasShortener: boolean;
  subdomainCount: number;
  displayMismatch?: boolean;
  warnings: string[];
}

export interface MaskResult {
  masked: string;
  redactedTypes: string[];
}

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'click', 'zip', 'mov', 'gq', 'ml', 'tk', 'cf', 'ga',
  'work', 'support', 'monster', 'buzz', 'rest', 'cam', 'fit', 'loan', 'club', 'online', 'site',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'lnkd.in',
]);

export function sanitizeControlChars(input: string): string {
  // Strip null bytes and non-printable control chars except newline and tab.
  return input.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
}

export function maskSensitiveData(raw: string): MaskResult {
  let masked = sanitizeControlChars(raw);
  const redactedTypes = new Set<string>();

  // 1. Explicit OTP / PIN / CVV patterns
  masked = masked.replace(
    /\b(otp|one[\s-]?time[\s-]?password|pin|mpin|cvv|cvc|passcode)\b([\s:=is-]*)(\d{3,8})/gi,
    (_m, label, sep) => {
      redactedTypes.add('OTP/PIN');
      return `${label}${sep}[REDACTED]`;
    }
  );

  // 2. Card numbers (13-19 digits with optional spaces/hyphens)
  masked = masked.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19) {
      redactedTypes.add('Payment Card');
      return `****-****-****-${digits.slice(-4)}`;
    }
    return match;
  });

  // 3. Aadhaar-like 12 digit numbers (4-4-4)
  masked = masked.replace(/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/g, () => {
    redactedTypes.add('Government ID');
    return 'XXXX-XXXX-[REDACTED]';
  });

  // 4. PAN card format (ABCDE1234F)
  masked = masked.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, () => {
    redactedTypes.add('PAN');
    return '[REDACTED_PAN]';
  });

  // 5. Indian/International phone numbers (preserve last 2 digits for context)
  masked = masked.replace(/(?<!\d)(\+?91[\s-]?)?([6-9]\d{4}[\s-]?\d{5}|\d{10})(?!\d)/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length >= 10 && digits.length <= 12) {
      redactedTypes.add('Phone Number');
      return `[REDACTED_PHONE_${digits.slice(-2)}]`;
    }
    return match;
  });

  // 6. Bank account number hints
  masked = masked.replace(
    /\b(a\/c|acct|account\s*(?:no|number)?)\b([\s:=.-]*)(\d{9,18})/gi,
    (_m, label, sep) => {
      redactedTypes.add('Bank Account');
      return `${label}${sep}[REDACTED_ACCT]`;
    }
  );

  return { masked, redactedTypes: Array.from(redactedTypes) };
}

export function extractUrls(text: string): string[] {
  const regex = /(?:https?:\/\/|www\.)[^\s<>"'()[\]{}]+/gi;
  const matches = text.match(regex) ?? [];
  const seen = new Set<string>();
  const cleaned: string[] = [];

  for (const m of matches) {
    const stripped = m.replace(/[.,;:!?]+$/, '');
    if (!seen.has(stripped)) {
      seen.add(stripped);
      cleaned.push(stripped);
    }
  }
  return cleaned.slice(0, 20);
}

export function inspectUrlSafely(rawUrl: string): ExtractedUrlInfo | null {
  const trimmed = sanitizeControlChars(rawUrl);
  if (!trimmed || trimmed.length > 2048) return null;

  // Reject whitespace and explicit non-HTTP/HTTPS schemes (e.g. javascript:, ftp:, data:, file:).
  if (/\s/.test(trimmed)) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return null;
  }

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || (!hostname.includes('.') && !hostname.includes(':') && hostname !== 'localhost')) {
    return null;
  }
  const warnings: string[] = [];
  const hasIpHost = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':');
  const hasPunycode = hostname.includes('xn--');
  const hasAtSymbol = trimmed.includes('@');
  const parts = hostname.split('.').filter(Boolean);
  const tld = parts.length > 0 ? parts[parts.length - 1] : '';
  const subdomainCount = Math.max(0, parts.length - 2);
  const hasSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const hasExcessiveSubdomains = subdomainCount >= 3;
  const hasEncodedBypass = /%(?:2[ef]|3a|40|00)|\\|%25/i.test(trimmed);
  const hasShortener = URL_SHORTENERS.has(hostname);

  if (parsed.protocol === 'http:') warnings.push('Uses unencrypted HTTP instead of HTTPS.');
  if (hasIpHost) warnings.push('Uses a raw IP address instead of a registered domain name.');
  if (hasPunycode) warnings.push('Uses punycode (xn--) which can mask lookalike internationalized characters.');
  if (hasAtSymbol) warnings.push('Contains an @ symbol that can obscure the real destination host.');
  if (hasSuspiciousTld) warnings.push(`Uses a frequently abused top-level domain (.${tld}).`);
  if (hasExcessiveSubdomains) warnings.push(`Contains ${subdomainCount} subdomain levels that may imitate a legitimate brand.`);
  if (hasEncodedBypass) warnings.push('Contains suspicious URL encoding patterns.');
  if (hasShortener) warnings.push('Uses a link shortener that hides the true final destination.');

  // Brand impersonation check in non-root subdomain/path segments
  const knownBrands = ['sbi', 'hdfc', 'icici', 'axis', 'paytm', 'phonepe', 'gpay', 'upi', 'npci', 'rbi', 'uidai', 'epfo', 'irctc', 'amazon', 'flipkart', 'microsoft', 'google', 'apple', 'netflix', 'dhl', 'fedex', 'indiamart'];
  const rootDomain = parts.slice(-2).join('.');
  for (const brand of knownBrands) {
    if (hostname.includes(brand) && !rootDomain.startsWith(`${brand}.`)) {
      warnings.push(`Mentions "${brand}" outside the primary root domain (${rootDomain}).`);
      break;
    }
  }

  return {
    raw: trimmed,
    normalized: `${parsed.protocol}//${hostname}${parsed.port ? `:${parsed.port}` : ''}${parsed.pathname}${parsed.search}`,
    protocol: parsed.protocol,
    hostname,
    port: parsed.port,
    pathname: parsed.pathname,
    search: parsed.search,
    hasIpHost,
    hasPunycode,
    hasAtSymbol,
    hasSuspiciousTld,
    hasExcessiveSubdomains,
    hasEncodedBypass,
    hasShortener,
    subdomainCount,
    warnings,
  };
}

export function extractSenderDetails(text: string): {
  emails: string[];
  claimedOrganizations: string[];
  hasFreeMailMismatch: boolean;
} {
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  const emails = Array.from(new Set(text.match(emailRegex) ?? [])).slice(0, 10);

  const orgPatterns = [
    { name: 'State Bank of India (SBI)', rx: /\b(sbi|state bank of india|yono)\b/i },
    { name: 'HDFC Bank', rx: /\bhdfc\b/i },
    { name: 'ICICI Bank', rx: /\bicici\b/i },
    { name: 'Axis Bank', rx: /\baxis bank\b/i },
    { name: 'Reserve Bank of India (RBI)', rx: /\b(rbi|reserve bank)\b/i },
    { name: 'Income Tax Department', rx: /\b(income tax|pan verification|e-filing)\b/i },
    { name: 'NPCI / UPI', rx: /\b(npci|upi|bhim)\b/i },
    { name: 'UIDAI / Aadhaar', rx: /\b(uidai|aadhaar|aadhar)\b/i },
    { name: 'India Post / Courier', rx: /\b(india post|dtdc|blue dart|bluedart|delhivery|fedex|dhl)\b/i },
    { name: 'Electricity / Telecom Board', rx: /\b(bescom|tsspdcl|tgspdcl|mseb|airtel|jio|vi\b|trai)\b/i },
    { name: 'Amazon / Flipkart', rx: /\b(amazon|flipkart)\b/i },
    { name: 'Paytm / PhonePe / Google Pay', rx: /\b(paytm|phonepe|gpay|google pay)\b/i },
    { name: 'Police / Cyber Cell / Customs', rx: /\b(cyber cell|cbi|ed notice|customs|digital arrest|police)\b/i },
  ];

  const claimedOrganizations = orgPatterns.filter((p) => p.rx.test(text)).map((p) => p.name);
  const freeMailDomains = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'proton.me', 'protonmail.com', 'rediffmail.com', 'ymail.com'];
  const hasFreeMailMismatch =
    claimedOrganizations.length > 0 &&
    emails.some((e) => {
      const domain = e.split('@')[1]?.toLowerCase() ?? '';
      return freeMailDomains.includes(domain);
    });

  return { emails, claimedOrganizations, hasFreeMailMismatch };
}

export function wrapUntrustedContent(label: string, content: string): string {
  // Neutralize closing delimiters to guard against prompt injection escaping.
  const neutralized = content.replace(/<\/?untrusted_input[^>]*>/gi, '[TAG_STRIPPED]');
  return `<untrusted_input source="${label}">\n${neutralized}\n</untrusted_input>`;
}
