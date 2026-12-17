/**
 * @fileoverview Local rule-based phishing detection engine for Gmail Add-on.
 * Runs synchronously with zero network latency when an email is opened.
 */

const FREE_EMAIL_PROVIDERS_ = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'ymail.com',
  'hotmail.com',
  'outlook.com',
  'live.com',
  'msn.com',
  'aol.com',
  'icloud.com',
  'me.com',
  'proton.me',
  'protonmail.com',
  'yandex.com',
  'mail.com',
  'gmx.com'
]);

const PROTECTED_BRANDS_ = [
  'paypal',
  'apple',
  'microsoft',
  'google',
  'amazon',
  'netflix',
  'meta',
  'facebook',
  'instagram',
  'chase',
  'bank of america',
  'citibank',
  'wells fargo',
  'hsbc',
  'barclays',
  'al rajhi',
  'alrajhi',
  'alahli',
  'snb',
  'riyad bank',
  'emirates nbd',
  'adcb',
  'qnb',
  'stc pay',
  'stcpay',
  'aramex',
  'dhl',
  'fedex'
];

const URL_SHORTENERS_ = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'bit.do',
  's.id',
  'clck.ru',
  'v.gd'
]);

const ENGLISH_URGENCY_KEYWORDS_ = [
  'verify your account',
  'account suspended',
  'account will be suspended',
  'urgent action required',
  'immediate action required',
  'confirm your identity',
  'unauthorized login',
  'unusual sign-in',
  'password expired',
  'within 24 hours',
  'within 48 hours',
  'click here immediately',
  'update your payment',
  'security alert',
  'account locked',
  'wire transfer'
];

const ARABIC_URGENCY_KEYWORDS_ = [
  'تم تعليق حسابك',
  'إيقاف حسابك',
  'إيقاف الحساب',
  'إجراء فوري',
  'تحديث البيانات',
  'تحديث بياناتك',
  'تأكيد الهوية',
  'التحقق من حسابك',
  'تسجيل دخول غير مصرح',
  'خلال 24 ساعة',
  'تأكيد الدفع',
  'فقدان الوصول',
  'تنبيه أمني',
  'عاجل'
];

const TWO_LEVEL_PUBLIC_SUFFIXES_ = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'com.sa',
  'com.eg',
  'com.ae',
  'co.jp',
  'com.br',
  'co.in'
]);

/**
 * Runs local phishing heuristics on an extracted Gmail message payload.
 *
 * @param {Object} messageData
 * @param {string} messageData.from - Raw From header.
 * @param {string} messageData.replyTo - Raw Reply-To header (empty if absent).
 * @param {string} messageData.subject - Email subject.
 * @param {string} messageData.plainBody - Plain text body.
 * @param {string} messageData.htmlBody - HTML body.
 * @return {{score: number, flags: string[], extractedUrls: string[]}}
 */
function runLocalHeuristics(messageData) {
  const data = messageData || {};
  const flags = [];
  let score = 0;

  const fromInfo = parseEmailAddress_(data.from);
  const replyToInfo = parseEmailAddress_(data.replyTo);

  // 1. Header Spoofing: Reply-To differs from From
  if (replyToInfo.email && fromInfo.email && replyToInfo.email !== fromInfo.email) {
    const sameDomain = replyToInfo.domain === fromInfo.domain;
    score += sameDomain ? 15 : 25;
    flags.push(
      'Header Spoofing: Reply-To (' + replyToInfo.email + ') differs from From (' + fromInfo.email + ').'
    );
  }

  // 1b. Cryptographic Email Authentication Failures (SPF / DKIM / DMARC)
  if (data.authResults && typeof data.authResults === 'string') {
    const failedAuth = [];
    if (/\bspf=(?:fail|softfail)\b/i.test(data.authResults)) failedAuth.push('SPF');
    if (/\bdkim=fail\b/i.test(data.authResults)) failedAuth.push('DKIM');
    if (/\bdmarc=fail\b/i.test(data.authResults)) failedAuth.push('DMARC');
    if (failedAuth.length > 0) {
      score += 25;
      flags.push(
        'Email Authentication Failure: Header reports failed ' + failedAuth.join('/') + ' verification.'
      );
    }
  }

  // 1c. Punycode / IDN Homograph Sender Domain
  if (fromInfo.domain && /(?:^|\.)xn--/i.test(fromInfo.domain)) {
    score += 25;
    flags.push(
      'Homograph Sender Domain: Sender uses Punycode lookalike domain "' + fromInfo.domain + '".'
    );
  }

  // 2. Brand Impersonation: Protected brand in display name using a free webmail provider
  if (fromInfo.displayName && fromInfo.domain && FREE_EMAIL_PROVIDERS_.has(fromInfo.domain)) {
    const normalizedDisplay = fromInfo.displayName.toLowerCase();
    const matchedBrand = PROTECTED_BRANDS_.find(function(brand) {
      return normalizedDisplay.indexOf(brand) !== -1;
    });
    if (matchedBrand) {
      score += 35;
      flags.push(
        'Brand Impersonation: Display name "' + fromInfo.displayName +
        '" uses free email provider "' + fromInfo.domain + '".'
      );
    }
  }

  // 3. Link Inspection: HTML <a href> extraction + plain text URL fallback
  const linkAnalysis = inspectLinks_(data.htmlBody || '', data.plainBody || '');
  score += linkAnalysis.score;
  linkAnalysis.flags.forEach(function(flag) {
    flags.push(flag);
  });

  // 4. Urgency & Social Engineering Keywords (English & Arabic)
  const urgencyAnalysis = inspectUrgencyKeywords_(data.subject || '', data.plainBody || '');
  score += urgencyAnalysis.score;
  urgencyAnalysis.flags.forEach(function(flag) {
    flags.push(flag);
  });

  return {
    score: Math.min(100, Math.max(0, score)),
    flags: flags,
    extractedUrls: linkAnalysis.extractedUrls
  };
}

/**
 * Parses display name, normalized email, and domain from a header string.
 *
 * @param {string} rawHeader
 * @return {{displayName: string, email: string, domain: string}}
 * @private
 */
function parseEmailAddress_(rawHeader) {
  if (!rawHeader || typeof rawHeader !== 'string') {
    return { displayName: '', email: '', domain: '' };
  }

  const trimmed = rawHeader.trim();
  if (!trimmed) {
    return { displayName: '', email: '', domain: '' };
  }

  // Match "Display Name <user@domain>" or "<user@domain>"
  const angleMatch = trimmed.match(/^(.*?)<\s*([^<>\s]+@[^<>\s]+)\s*>/);
  if (angleMatch) {
    const displayName = angleMatch[1].replace(/^["'\s]+|["'\s]+$/g, '');
    const email = angleMatch[2].toLowerCase();
    const domain = extractDomainFromEmail_(email);
    return { displayName: displayName, email: email, domain: domain };
  }

  // Fallback to bare email address
  const bareMatch = trimmed.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (bareMatch) {
    const email = bareMatch[1].toLowerCase();
    return { displayName: '', email: email, domain: extractDomainFromEmail_(email) };
  }

  return { displayName: trimmed, email: '', domain: '' };
}

/**
 * Extracts domain portion from a normalized email address.
 *
 * @param {string} email
 * @return {string}
 * @private
 */
function extractDomainFromEmail_(email) {
  const atIndex = email.lastIndexOf('@');
  return atIndex !== -1 ? email.slice(atIndex + 1).toLowerCase() : '';
}

/**
 * Inspects HTML anchor links and plain-text URLs for phishing indicators.
 *
 * @param {string} htmlBody
 * @param {string} plainBody
 * @return {{score: number, flags: string[], extractedUrls: string[]}}
 * @private
 */
function inspectLinks_(htmlBody, plainBody) {
  const flags = [];
  const seenUrls = new Set();
  const extractedUrls = [];
  let score = 0;

  let hasHttpLink = false;
  const ipUrls = [];
  const shortenerUrls = [];
  const punycodeHosts = [];
  const mismatchDetails = [];

  // Extract <a href="...">anchor text</a> pairs
  const anchorRegex = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
  let match;
  while ((match = anchorRegex.exec(htmlBody)) !== null) {
    const rawHref = decodeBasicHtmlEntities_(match[1] || match[2] || match[3] || '').trim();
    const anchorText = stripHtmlTags_(match[4] || '').trim();

    if (!isHttpUrl_(rawHref)) {
      continue;
    }

    if (!seenUrls.has(rawHref)) {
      seenUrls.add(rawHref);
      extractedUrls.push(rawHref);
    }

    // Check anchor text vs href host mismatch
    const anchorHost = extractUrlLikeHostFromText_(anchorText);
    const hrefHost = extractHostFromUrl_(rawHref);
    if (anchorHost && hrefHost) {
      if (getRegistrableDomain_(anchorHost) !== getRegistrableDomain_(hrefHost)) {
        mismatchDetails.push(anchorHost + ' -> ' + hrefHost);
      }
    }
  }

  // Extract any remaining raw URLs from plain text body
  const plainUrlRegex = /https?:\/\/[^\s<>"')\]\}]+/gi;
  while ((match = plainUrlRegex.exec(plainBody)) !== null) {
    const cleanUrl = match[0].replace(/[.,;:!?]+$/, '');
    if (isHttpUrl_(cleanUrl) && !seenUrls.has(cleanUrl)) {
      seenUrls.add(cleanUrl);
      extractedUrls.push(cleanUrl);
    }
  }

  // Evaluate URL-level heuristics
  extractedUrls.forEach(function(url) {
    if (/^http:\/\//i.test(url)) {
      hasHttpLink = true;
    }

    const host = extractHostFromUrl_(url);
    if (!host) {
      return;
    }

    if (isIpAddressHost_(host)) {
      ipUrls.push(url);
    }

    if (URL_SHORTENERS_.has(host) || URL_SHORTENERS_.has(getRegistrableDomain_(host))) {
      shortenerUrls.push(host);
    }

    if (/(?:^|\.)xn--/i.test(host)) {
      punycodeHosts.push(host);
    }
  });

  if (hasHttpLink) {
    score += 10;
    flags.push('Insecure Link: Email contains unencrypted http:// link(s).');
  }

  if (ipUrls.length > 0) {
    score += 30;
    flags.push('Direct IP URL: Link points directly to an IP address (' + ipUrls[0] + ').');
  }

  if (shortenerUrls.length > 0) {
    score += 15;
    flags.push('URL Shortener: Link uses obfuscating shortener (' + Array.from(new Set(shortenerUrls)).join(', ') + ').');
  }

  if (punycodeHosts.length > 0) {
    score += 25;
    flags.push('Homograph / Punycode URL: Link uses IDN lookalike domain (' + Array.from(new Set(punycodeHosts)).join(', ') + ').');
  }

  if (mismatchDetails.length > 0) {
    score += 35;
    flags.push('Anchor Text Mismatch: Visible link text does not match destination (' + mismatchDetails[0] + ').');
  }

  return {
    score: score,
    flags: flags,
    extractedUrls: extractedUrls
  };
}

/**
 * Scans subject and body for English and Arabic social engineering triggers.
 *
 * @param {string} subject
 * @param {string} plainBody
 * @return {{score: number, flags: string[]}}
 * @private
 */
function inspectUrgencyKeywords_(subject, plainBody) {
  const combinedLower = (subject + '\n' + plainBody).toLowerCase();
  const normalizedArabic = normalizeArabic_(subject + '\n' + plainBody);

  const matchedEn = ENGLISH_URGENCY_KEYWORDS_.filter(function(kw) {
    return combinedLower.indexOf(kw) !== -1;
  });

  const matchedAr = ARABIC_URGENCY_KEYWORDS_.filter(function(kw) {
    return normalizedArabic.indexOf(normalizeArabic_(kw)) !== -1;
  });

  const totalMatches = matchedEn.length + matchedAr.length;
  if (totalMatches === 0) {
    return { score: 0, flags: [] };
  }

  const flags = [];
  if (matchedEn.length > 0) {
    flags.push('Urgency Keywords (EN): "' + matchedEn.slice(0, 3).join('", "') + '"');
  }
  if (matchedAr.length > 0) {
    flags.push('Urgency Keywords (AR): "' + matchedAr.slice(0, 3).join('", "') + '"');
  }

  return {
    score: Math.min(30, totalMatches * 10),
    flags: flags
  };
}

/**
 * Normalizes Arabic text by removing diacritics/tatweel and unifying Alef/Teh forms.
 *
 * @param {string} text
 * @return {string}
 * @private
 */
function normalizeArabic_(text) {
  return text
    .replace(/[\u064B-\u065F\u0670\u0640]/g, '')
    .replace(/[أإآ]/g, 'ا')
    .replace(/ى/g, 'ي')
    .replace(/ة/g, 'ه');
}

/**
 * Checks whether a string is an HTTP or HTTPS URL.
 *
 * @param {string} url
 * @return {boolean}
 * @private
 */
function isHttpUrl_(url) {
  return /^https?:\/\/.+/i.test(url);
}

/**
 * Extracts lowercased hostname without port from an HTTP(S) URL.
 *
 * @param {string} url
 * @return {string}
 * @private
 */
function extractHostFromUrl_(url) {
  const match = url.match(/^https?:\/\/(?:[^@/\s]+@)?(\[[^\]]+\]|[^:/?#\s]+)/i);
  return match ? match[1].toLowerCase() : '';
}

/**
 * Detects whether visible anchor text looks like a URL or domain and returns its host.
 *
 * @param {string} text
 * @return {string}
 * @private
 */
function extractUrlLikeHostFromText_(text) {
  if (!text) {
    return '';
  }

  const trimmed = text.trim();
  const explicitUrlMatch = trimmed.match(/https?:\/\/(?:[^@/\s]+@)?(\[[^\]]+\]|[^:/?#\s]+)/i);
  if (explicitUrlMatch) {
    return explicitUrlMatch[1].toLowerCase();
  }

  // Match bare domain-like anchor text (no spaces), e.g., "www.paypal.com/verify"
  if (!/\s/.test(trimmed)) {
    const bareDomainMatch = trimmed.match(/^([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:\/.*)?$/i);
    if (bareDomainMatch) {
      const candidate = bareDomainMatch[1].toLowerCase();
      const tld = candidate.split('.').pop();
      if (tld && tld.length >= 2 && !/^\d+$/.test(tld)) {
        return candidate;
      }
    }
  }

  return '';
}

/**
 * Returns the approximate registrable domain (eTLD+1) for host comparison.
 *
 * @param {string} host
 * @return {string}
 * @private
 */
function getRegistrableDomain_(host) {
  if (!host || isIpAddressHost_(host)) {
    return host;
  }

  const parts = host.replace(/\.+$/, '').split('.');
  if (parts.length <= 2) {
    return parts.join('.');
  }

  const lastTwo = parts.slice(-2).join('.');
  if (TWO_LEVEL_PUBLIC_SUFFIXES_.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }

  return lastTwo;
}

/**
 * Checks whether a hostname is an IPv4, IPv6 literal, or numeric/hex IP representation.
 *
 * @param {string} host
 * @return {boolean}
 * @private
 */
function isIpAddressHost_(host) {
  if (!host) {
    return false;
  }

  // IPv6 bracketed literal
  if (host.charAt(0) === '[' && host.charAt(host.length - 1) === ']') {
    return true;
  }

  // Standard dotted IPv4
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return true;
  }

  // Decimal integer or hex IP obfuscation
  if (/^(?:0x[0-9a-f]+|\d{7,10})$/i.test(host)) {
    return true;
  }

  return false;
}

/**
 * Decodes common HTML entities found in href attributes.
 *
 * @param {string} value
 * @return {string}
 * @private
 */
function decodeBasicHtmlEntities_(value) {
  return value
    .replace(/&amp;/gi, '&')
    .replace(/&#38;/g, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>');
}

/**
 * Strips HTML tags from anchor inner text.
 *
 * @param {string} html
 * @return {string}
 * @private
 */
function stripHtmlTags_(html) {
  return html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');
}
