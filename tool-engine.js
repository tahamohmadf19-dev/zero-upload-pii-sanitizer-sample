/**
 * Zero-Upload Browser PII Redactor — Free Open-Source Engine (MIT License)
 * 100% client-side, zero network calls, zero external dependencies.
 * Dual-mode: Browser global (`window.LocalPiiRedactor`) & Node.js module.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.LocalPiiRedactor = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const FREE_MAX_CSV_ROWS = 50;

  /**
   * Official ISO 13616 IBAN lengths by ISO 3166-1 alpha-2 country code.
   */
  const IBAN_LENGTHS = Object.freeze({
    AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
    BH: 22, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22,
    DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27,
    GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28,
    IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
    LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27,
    MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15,
    PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24,
    SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28,
    TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20
  });

  const UK_NINO_FORBIDDEN_PREFIXES = new Set(['BG', 'GB', 'KN', 'NK', 'NT', 'TN', 'ZZ']);

  /**
   * Luhn (Mod 10) validator for payment card numbers (13-19 digits).
   * Rejects non-digit/separator characters and all-zero sequences.
   */
  function isValidLuhn(raw) {
    if (typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (!/^[0-9][0-9 -]+[0-9]$/.test(trimmed)) return false;
    const digits = trimmed.replace(/[ -]/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^0+$/.test(digits)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (d < 0 || d > 9) return false;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /**
   * ISO 7064 Mod 97-10 IBAN validator supporting multi-country EU/UK/Jordan/global IBANs.
   */
  function isValidIban(raw) {
    if (typeof raw !== 'string') return false;
    const normalized = raw.replace(/[\s-]+/g, '').toUpperCase();
    if (normalized.length < 15 || normalized.length > 34) return false;
    if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(normalized)) return false;

    const country = normalized.slice(0, 2);
    const expectedLen = IBAN_LENGTHS[country];
    if (!expectedLen || normalized.length !== expectedLen) return false;

    const rearranged = normalized.slice(4) + normalized.slice(0, 4);
    let remainder = 0;
    for (let i = 0; i < rearranged.length; i++) {
      const code = rearranged.charCodeAt(i);
      if (code >= 48 && code <= 57) {
        remainder = (remainder * 10 + (code - 48)) % 97;
      } else if (code >= 65 && code <= 90) {
        const val = code - 55; // A=10 .. Z=35
        remainder = (remainder * 100 + val) % 97;
      } else {
        return false;
      }
    }
    return remainder === 1;
  }

  /**
   * US Social Security Number validator with official SSA area/group/serial exclusions.
   * Excludes area 000, 666, 900-999; group 00; serial 0000.
   */
  function isValidUsSsn(raw) {
    if (typeof raw !== 'string') return false;
    const m = /^(\d{3})[- ](\d{2})[- ](\d{4})$/.exec(raw.trim());
    if (!m) return false;
    const area = parseInt(m[1], 10);
    const group = parseInt(m[2], 10);
    const serial = parseInt(m[3], 10);
    if (area === 0 || area === 666 || area >= 900) return false;
    if (group === 0) return false;
    if (serial === 0) return false;
    return true;
  }

  /**
   * IPv4 address validator (four octets 0-255, rejecting leading-zero ambiguity like 01.02.03.04).
   */
  function isValidIpv4(raw) {
    if (typeof raw !== 'string') return false;
    const parts = raw.trim().split('.');
    if (parts.length !== 4) return false;
    for (let i = 0; i < 4; i++) {
      const p = parts[i];
      if (!/^\d{1,3}$/.test(p)) return false;
      if (p.length > 1 && p.startsWith('0')) return false;
      const n = parseInt(p, 10);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }

  /**
   * UK National Insurance Number (NINO) validator per HMRC rules.
   */
  function isValidUkNino(raw) {
    if (typeof raw !== 'string') return false;
    const compact = raw.replace(/\s+/g, '').toUpperCase();
    if (!/^[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]$/.test(compact)) return false;
    const prefix = compact.slice(0, 2);
    if (UK_NINO_FORBIDDEN_PREFIXES.has(prefix)) return false;
    return true;
  }

  /**
   * EU VAT / TIN pattern validator covering major EU member states + GB.
   */
  const EU_VAT_REGEXES = [
    /^ATU\d{8}$/,
    /^BE0\d{9}$/,
    /^BG\d{9,10}$/,
    /^CY\d{8}[A-Z]$/,
    /^CZ\d{8,10}$/,
    /^DE\d{9}$/,
    /^DK\d{8}$/,
    /^EE\d{9}$/,
    /^EL\d{9}$/,
    /^ES[A-Z0-9]\d{7}[A-Z0-9]$/,
    /^FI\d{8}$/,
    /^FR[A-HJ-NP-Z0-9]{2}\d{9}$/,
    /^GB(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})$/,
    /^HR\d{11}$/,
    /^HU\d{8}$/,
    /^IE(?:\d{7}[A-W]{1,2}|\d[A-Z+*]\d{5}[A-W])$/,
    /^IT\d{11}$/,
    /^LT(?:\d{9}|\d{12})$/,
    /^LU\d{8}$/,
    /^LV\d{11}$/,
    /^MT\d{8}$/,
    /^NL\d{9}B\d{2}$/,
    /^PL\d{10}$/,
    /^PT\d{9}$/,
    /^RO\d{2,10}$/,
    /^SE\d{12}$/,
    /^SI\d{8}$/,
    /^SK\d{10}$/
  ];

  function isValidEuVat(raw) {
    if (typeof raw !== 'string') return false;
    const compact = raw.replace(/[\s.-]+/g, '').toUpperCase();
    for (let i = 0; i < EU_VAT_REGEXES.length; i++) {
      if (EU_VAT_REGEXES[i].test(compact)) return true;
    }
    return false;
  }

  /**
   * Phone validator ensuring realistic international/local digit bounds and avoiding dates/SSNs.
   */
  function isValidPhone(raw) {
    if (typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    // Exclude ISO dates (YYYY-MM-DD) and SSN format (XXX-XX-XXXX)
    if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return false;
    if (/^\d{3}-\d{2}-\d{4}$/.test(trimmed)) return false;
    const digits = trimmed.replace(/\D/g, '');
    if (trimmed.startsWith('+')) {
      return digits.length >= 8 && digits.length <= 15;
    }
    return digits.length >= 10 && digits.length <= 15;
  }

  /**
   * RFC 4180-compliant delimited text (CSV/TSV/semicolon) parser.
   * Handles quoted fields, embedded delimiters, escaped quotes (""), and embedded newlines.
   */
  function parseDelimited(text, delimiter) {
    const sep = delimiter || detectDelimiter(text);
    const rows = [];
    if (!text) return rows;

    let currentRow = [];
    let currentField = '';
    let inQuotes = false;
    let i = 0;
    const len = text.length;

    while (i < len) {
      const ch = text[i];

      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < len && text[i + 1] === '"') {
            currentField += '"';
            i += 2;
            continue;
          } else {
            inQuotes = false;
            i += 1;
            continue;
          }
        } else {
          currentField += ch;
          i += 1;
          continue;
        }
      }

      if (ch === '"' && currentField.length === 0) {
        inQuotes = true;
        i += 1;
        continue;
      }

      if (ch === sep) {
        currentRow.push(currentField);
        currentField = '';
        i += 1;
        continue;
      }

      if (ch === '\r') {
        currentRow.push(currentField);
        rows.push(currentRow);
        currentRow = [];
        currentField = '';
        if (i + 1 < len && text[i + 1] === '\n') {
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }

      if (ch === '\n') {
        currentRow.push(currentField);
        rows.push(currentRow);
        currentRow = [];
        currentField = '';
        i += 1;
        continue;
      }

      currentField += ch;
      i += 1;
    }

    // Push final cell/row if there is trailing data or an open row
    if (currentField.length > 0 || currentRow.length > 0) {
      currentRow.push(currentField);
      rows.push(currentRow);
    }

    return rows;
  }

  /**
   * RFC 4180-compliant delimited text serializer.
   */
  function serializeDelimited(rows, delimiter) {
    const sep = delimiter || ',';
    const lines = [];
    for (let r = 0; r < rows.length; r++) {
      const row = rows[r];
      const cells = [];
      for (let c = 0; c < row.length; c++) {
        const val = row[c] === null || row[c] === undefined ? '' : String(row[c]);
        const mustQuote =
          val.includes(sep) ||
          val.includes('"') ||
          val.includes('\n') ||
          val.includes('\r');
        if (mustQuote) {
          cells.push('"' + val.replace(/"/g, '""') + '"');
        } else {
          cells.push(val);
        }
      }
      lines.push(cells.join(sep));
    }
    return lines.join('\n');
  }

  /**
   * Auto-detects comma, tab, or semicolon delimiter from the first non-empty line.
   */
  function detectDelimiter(text) {
    if (!text) return ',';
    const firstLine = text.split(/\r?\n/)[0] || '';
    const counts = {
      ',': 0,
      '\t': 0,
      ';': 0
    };
    let inQuotes = false;
    for (let i = 0; i < firstLine.length; i++) {
      const ch = firstLine[i];
      if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (!inQuotes && counts[ch] !== undefined) {
        counts[ch] += 1;
      }
    }
    if (counts['\t'] > counts[','] && counts['\t'] >= counts[';']) return '\t';
    if (counts[';'] > counts[','] && counts[';'] > counts['\t']) return ';';
    return ',';
  }

  /**
   * Ordered detector definitions with algorithmic validators and priorities.
   * Higher priority wins on overlapping spans.
   */
  const DETECTORS = [
    {
      id: 'email',
      category: 'EMAIL',
      label: 'Email Address',
      priority: 100,
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
      validate: function (m) {
        return !m.includes('..');
      }
    },
    {
      id: 'iban',
      category: 'IBAN',
      label: 'IBAN (ISO 7064 Mod 97-10)',
      priority: 95,
      regex: /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/g,
      validate: isValidIban
    },
    {
      id: 'card',
      category: 'CARD',
      label: 'Payment Card (Luhn)',
      priority: 90,
      regex: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,
      validate: isValidLuhn
    },
    {
      id: 'ssn',
      category: 'SSN',
      label: 'US SSN',
      priority: 85,
      regex: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g,
      validate: isValidUsSsn
    },
    {
      id: 'uk_nino',
      category: 'UK_NINO',
      label: 'UK NINO',
      priority: 80,
      regex: /\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/gi,
      validate: isValidUkNino
    },
    {
      id: 'eu_vat',
      category: 'EU_VAT',
      label: 'EU VAT / TIN',
      priority: 75,
      regex: /\b(?:ATU\d{8}|BE0\d{9}|BG\d{9,10}|CY\d{8}[A-Z]|CZ\d{8,10}|DE\d{9}|DK\d{8}|EE\d{9}|EL\d{9}|ES[A-Z0-9]\d{7}[A-Z0-9]|FI\d{8}|FR[A-HJ-NP-Z0-9]{2}\d{9}|GB(?:\d{9}|\d{12})|HR\d{11}|HU\d{8}|IE(?:\d{7}[A-W]{1,2}|\d[A-Z+*]\d{5}[A-W])|IT\d{11}|LT(?:\d{9}|\d{12})|LU\d{8}|LV\d{11}|MT\d{8}|NL\d{9}B\d{2}|PL\d{10}|PT\d{9}|RO\d{2,10}|SE\d{12}|SI\d{8}|SK\d{10})\b/g,
      validate: isValidEuVat
    },
    {
      id: 'ipv4',
      category: 'IPV4',
      label: 'IPv4 Address',
      priority: 70,
      regex: /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g,
      validate: isValidIpv4
    },
    {
      id: 'phone',
      category: 'PHONE',
      label: 'Phone Number',
      priority: 60,
      regex: /(?<![\w+])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){6,13}\d|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\d{3}[-.\s]\d{3}[-.\s]\d{4})(?!\d)/g,
      validate: isValidPhone
    }
  ];

  const NON_PERSON_HEADER_WORDS = new Set([
    'total', 'amount', 'price', 'cost', 'fee', 'tax', 'rate', 'ratio', 'score', 'rank', 'grade',
    'date', 'time', 'year', 'month', 'week', 'day', 'quarter', 'period', 'cycle', 'phase',
    'status', 'state', 'stage', 'type', 'kind', 'class', 'tier', 'level', 'mode', 'format',
    'code', 'id', 'key', 'ref', 'reference', 'number', 'no', 'num', 'count', 'qty', 'quantity', 'index',
    'name', 'names', 'title', 'label', 'header', 'column', 'row', 'field', 'value', 'values', 'item', 'items',
    'summary', 'report', 'review', 'audit', 'log', 'notes', 'note', 'comment', 'comments', 'description', 'details',
    'section', 'group', 'category', 'department', 'division', 'unit', 'team', 'office', 'branch', 'region', 'zone',
    'country', 'city', 'street', 'postal', 'zip', 'address', 'location', 'site', 'floor', 'building',
    'currency', 'balance', 'budget', 'revenue', 'profit', 'loss', 'margin', 'credit', 'debit', 'limit', 'payment',
    'salary', 'bonus', 'wage', 'pay', 'compensation', 'stipend', 'deduction', 'commission', 'equity', 'merit',
    'order', 'invoice', 'receipt', 'contract', 'policy', 'matter', 'case', 'docket', 'ticket', 'claim',
    'product', 'service', 'project', 'program', 'system', 'server', 'host', 'network', 'app', 'platform',
    'account', 'bank', 'wire', 'transfer', 'card', 'iban', 'swift', 'bic', 'vat', 'tin', 'ssn', 'nino', 'dob',
    'email', 'phone', 'mobile', 'fax', 'contact', 'work', 'home', 'personal', 'billing', 'mailing', 'shipping',
    'primary', 'secondary', 'backup', 'default', 'general', 'public', 'private', 'internal', 'external',
    'first', 'last', 'middle', 'full', 'legal', 'maiden', 'preferred', 'display', 'short', 'long',
    'active', 'inactive', 'pending', 'approved', 'rejected', 'closed', 'open', 'draft', 'final', 'verified',
    'synthetic', 'sample', 'test', 'demo', 'fixture', 'mock', 'example', 'placeholder',
    'employee', 'employees', 'staff', 'worker', 'manager', 'supervisor', 'director', 'client', 'customer',
    'vendor', 'supplier', 'partner', 'company', 'organization', 'org', 'corp', 'corporation', 'inc', 'ltd', 'llc', 'gmbh',
    'annual', 'monthly', 'weekly', 'daily', 'hourly', 'base', 'gross', 'net', 'target', 'actual', 'planned',
    'start', 'end', 'created', 'updated', 'modified', 'deleted', 'expired', 'effective', 'due',
    'input', 'output', 'source', 'result', 'error', 'warning', 'info', 'metadata', 'config', 'setting',
    'social', 'security', 'national', 'insurance', 'passport', 'license', 'birth', 'hire', 'termination'
  ]);

  function isLikelyPersonNameHeader(raw) {
    if (typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (trimmed.length < 3 || trimmed.length > 64) return false;
    if (/[0-9@/\\_[\]:;=$]/.test(trimmed)) return false;

    const firstLastRe = /^(?:(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+)?[A-Z][a-z'\u2019-]+(?:-[A-Z][a-z'\u2019-]+)?(?:\s+(?:[A-Z]\.?|[A-Z][a-z'\u2019-]+(?:-[A-Z][a-z'\u2019-]+)?|van|von|de|del|da|di|la|le|bin|ibn)){1,3}$/;
    const lastFirstRe = /^[A-Z][a-z'\u2019-]+(?:-[A-Z][a-z'\u2019-]+)?,\s+[A-Z][a-z'\u2019-]+(?:-[A-Z][a-z'\u2019-]+)?$/;
    if (!firstLastRe.test(trimmed) && !lastFirstRe.test(trimmed)) return false;

    const particles = new Set(['mr', 'mrs', 'ms', 'miss', 'dr', 'prof', 'van', 'von', 'de', 'del', 'da', 'di', 'la', 'le', 'bin', 'ibn']);
    const words = trimmed
      .replace(/,/g, ' ')
      .split(/\s+/)
      .map(function (w) { return w.replace(/\.$/, '').toLowerCase(); })
      .filter(function (w) { return w.length > 1 && !particles.has(w); });

    if (words.length < 2) return false;
    for (let i = 0; i < words.length; i++) {
      if (NON_PERSON_HEADER_WORDS.has(words[i])) return false;
    }
    return true;
  }

  const TOKEN_LITERAL_RE = /\[[A-Z][A-Z0-9_]*_\d{3,}\]/g;

  function collectReservedLiteralsFromString(str, targetSet) {
    if (typeof str !== 'string' || !str) return;
    TOKEN_LITERAL_RE.lastIndex = 0;
    let m;
    while ((m = TOKEN_LITERAL_RE.exec(str)) !== null) {
      targetSet.add(m[0]);
    }
  }

  function collectReservedLiteralsFromMatrix(rows, targetSet) {
    if (!Array.isArray(rows)) return;
    for (let r = 0; r < rows.length; r++) {
      const row = rows[r];
      if (!Array.isArray(row)) continue;
      for (let c = 0; c < row.length; c++) {
        if (typeof row[c] === 'string') {
          collectReservedLiteralsFromString(row[c], targetSet);
        }
      }
    }
  }

  function createSessionState() {
    return {
      counters: Object.create(null),
      valueToToken: Object.create(null), // key: `${category}::${rawValue}` -> token
      tokenToValue: Object.create(null), // key: token -> rawValue
      tokenMeta: Object.create(null),    // key: token -> { category, count }
      reservedLiterals: new Set()
    };
  }

  function assignToken(state, category, rawValue, mode) {
    if (mode === 'irreversible') {
      return '[REDACTED_' + category + ']';
    }
    const mapKey = category + '::' + rawValue;
    if (state.valueToToken[mapKey]) {
      const existing = state.valueToToken[mapKey];
      state.tokenMeta[existing].count += 1;
      return existing;
    }
    let token;
    do {
      const nextNum = (state.counters[category] || 0) + 1;
      state.counters[category] = nextNum;
      const padded = String(nextNum).padStart(3, '0');
      token = '[' + category + '_' + padded + ']';
    } while (
      (state.reservedLiterals && state.reservedLiterals.has(token)) ||
      Object.prototype.hasOwnProperty.call(state.tokenToValue, token)
    );
    if (state.reservedLiterals) state.reservedLiterals.add(token);
    state.valueToToken[mapKey] = token;
    state.tokenToValue[token] = rawValue;
    state.tokenMeta[token] = { category: category, count: 1 };
    return token;
  }

  /**
   * Allocates a collision-safe token for sensitive CSV headers so duplicate or colliding
   * headers never overwrite each other in either pseudonymize or irreversible mode.
   */
  function assignUniqueHeaderToken(state, category, rawHeader, mode, usedHeaders, reservedHeaders) {
    const headerCat = 'HEADER_' + category;
    if (mode === 'irreversible') {
      const counterKey = 'REDACTED_' + headerCat;
      let candidate;
      do {
        const nextNum = (state.counters[counterKey] || 0) + 1;
        state.counters[counterKey] = nextNum;
        candidate = '[REDACTED_' + headerCat + '_' + String(nextNum).padStart(3, '0') + ']';
      } while (
        usedHeaders.has(candidate) ||
        reservedHeaders.has(candidate) ||
        (state.reservedLiterals && state.reservedLiterals.has(candidate))
      );
      if (state.reservedLiterals) state.reservedLiterals.add(candidate);
      return candidate;
    }

    let candidate;
    do {
      const nextNum = (state.counters[headerCat] || 0) + 1;
      state.counters[headerCat] = nextNum;
      candidate = '[' + headerCat + '_' + String(nextNum).padStart(3, '0') + ']';
    } while (
      usedHeaders.has(candidate) ||
      reservedHeaders.has(candidate) ||
      (state.reservedLiterals && state.reservedLiterals.has(candidate)) ||
      Object.prototype.hasOwnProperty.call(state.tokenToValue, candidate)
    );
    if (state.reservedLiterals) state.reservedLiterals.add(candidate);

    const mapKey = headerCat + '::' + rawHeader;
    if (!state.valueToToken[mapKey]) {
      state.valueToToken[mapKey] = candidate;
    }
    state.tokenToValue[candidate] = rawHeader;
    state.tokenMeta[candidate] = { category: headerCat, count: 1 };
    return candidate;
  }

  /**
   * Finds non-overlapping validated PII matches in a single string.
   */
  function detectMatches(text, enabledRules) {
    if (!text || typeof text !== 'string') return [];
    const candidates = [];

    for (let i = 0; i < DETECTORS.length; i++) {
      const det = DETECTORS[i];
      if (enabledRules && enabledRules[det.id] === false) continue;

      const re = new RegExp(det.regex.source, det.regex.flags);
      let match;
      while ((match = re.exec(text)) !== null) {
        const value = match[0];
        if (!value) {
          re.lastIndex += 1;
          continue;
        }
        if (det.validate(value)) {
          candidates.push({
            start: match.index,
            end: match.index + value.length,
            value: value,
            ruleId: det.id,
            category: det.category,
            priority: det.priority
          });
        }
      }
    }

    // Sort by highest priority first, then longest span, then earliest start
    candidates.sort(function (a, b) {
      if (b.priority !== a.priority) return b.priority - a.priority;
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const accepted = [];
    for (let i = 0; i < candidates.length; i++) {
      const cand = candidates[i];
      let overlaps = false;
      for (let j = 0; j < accepted.length; j++) {
        const existing = accepted[j];
        if (cand.start < existing.end && cand.end > existing.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        accepted.push(cand);
      }
    }

    accepted.sort(function (a, b) {
      return a.start - b.start;
    });
    return accepted;
  }

  /**
   * Sanitizes a plain text string using either irreversible redaction or reversible pseudonymization.
   */
  function sanitizeText(text, options, sharedState) {
    const opts = options || {};
    const mode = opts.mode === 'pseudonymize' ? 'pseudonymize' : 'irreversible';
    const enabledRules = opts.enabledRules || null;
    const state = sharedState || createSessionState();

    const input = typeof text === 'string' ? text : '';
    if (!sharedState && state.reservedLiterals) {
      collectReservedLiteralsFromString(input, state.reservedLiterals);
    }
    const matches = detectMatches(input, enabledRules);

    const byCategory = Object.create(null);
    const findings = [];
    let out = '';
    let cursor = 0;

    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      out += input.slice(cursor, m.start);
      const token = assignToken(state, m.category, m.value, mode);
      out += token;
      cursor = m.end;

      byCategory[m.category] = (byCategory[m.category] || 0) + 1;
      findings.push({
        ruleId: m.ruleId,
        category: m.category,
        start: m.start,
        end: m.end,
        token: token
      });
    }
    out += input.slice(cursor);

    return {
      sanitizedText: out,
      mode: mode,
      stats: {
        totalMatches: matches.length,
        byCategory: byCategory
      },
      findings: findings,
      tokenMap: Object.assign({}, state.tokenToValue)
    };
  }

  /**
   * Sanitizes CSV/TSV text in the Free edition (sanitizes PII in header row with collision-safe
   * disambiguation, caps at 50 data rows).
   */
  function sanitizeCsv(csvText, options) {
    const opts = options || {};
    const mode = opts.mode === 'pseudonymize' ? 'pseudonymize' : 'irreversible';
    const enabledRules = opts.enabledRules || null;
    const maxRows = typeof opts.maxRows === 'number' ? opts.maxRows : FREE_MAX_CSV_ROWS;
    const delimiter = opts.delimiter || detectDelimiter(csvText);
    const sanitizeHeaders = opts.sanitizeHeaders !== false;
    const pseudonymizeHeaders = opts.pseudonymizeHeaders === true || opts.sanitizeHeaders === 'all';

    const rows = parseDelimited(csvText || '', delimiter);
    if (rows.length === 0) {
      return {
        sanitizedCsv: '',
        delimiter: delimiter,
        totalDataRows: 0,
        processedDataRows: 0,
        truncated: false,
        stats: { totalMatches: 0, byCategory: {} },
        findings: [],
        tokenMap: {}
      };
    }

    const header = rows[0];
    const dataRows = rows.slice(1);
    const truncated = dataRows.length > maxRows;
    const activeDataRows = truncated ? dataRows.slice(0, maxRows) : dataRows;

    const state = createSessionState();
    collectReservedLiteralsFromMatrix([header].concat(activeDataRows), state.reservedLiterals);
    const byCategory = Object.create(null);
    const findings = [];
    let totalMatches = 0;

    // Pass 1: classify which header cells contain PII (or require header pseudonymization)
    const headerPlans = [];
    const reservedHeaders = new Set();
    for (let c = 0; c < header.length; c++) {
      const rawHeader = header[c] === undefined || header[c] === null ? '' : String(header[c]);
      let sensitive = false;
      let category = null;
      let ruleId = null;

      if (rawHeader.trim() !== '') {
        if (sanitizeHeaders) {
          const hMatches = detectMatches(rawHeader, enabledRules);
          if (hMatches.length > 0) {
            // Highest priority match wins
            let best = hMatches[0];
            for (let m = 1; m < hMatches.length; m++) {
              if (hMatches[m].priority > best.priority) best = hMatches[m];
            }
            sensitive = true;
            category = best.category;
            ruleId = 'csv_header:' + best.ruleId;
          } else if (isLikelyPersonNameHeader(rawHeader)) {
            sensitive = true;
            category = 'PERSON';
            ruleId = 'csv_header:person';
          }
        }
        if (!sensitive && pseudonymizeHeaders) {
          sensitive = true;
          category = 'COL';
          ruleId = 'csv_header:pseudonymize';
        }
      }

      if (!sensitive) {
        reservedHeaders.add(rawHeader);
      }
      headerPlans.push({
        rawHeader: rawHeader,
        sensitive: sensitive,
        category: category,
        ruleId: ruleId
      });
    }

    // Pass 2: build collision-safe sanitized header row
    const usedHeaders = new Set();
    const sanitizedHeader = [];
    const auditColumnLabels = [];
    for (let c = 0; c < headerPlans.length; c++) {
      const hp = headerPlans[c];
      if (hp.sensitive) {
        const token = assignUniqueHeaderToken(state, hp.category, hp.rawHeader, mode, usedHeaders, reservedHeaders);
        usedHeaders.add(token);
        sanitizedHeader.push(token);
        const colLabel = 'col_' + c + '(' + token + ')';
        auditColumnLabels.push(colLabel);
        const headerCat = 'HEADER_' + hp.category;
        totalMatches += 1;
        byCategory[headerCat] = (byCategory[headerCat] || 0) + 1;
        findings.push({
          row: 1,
          column: colLabel,
          ruleId: hp.ruleId,
          category: headerCat,
          token: token
        });
      } else {
        usedHeaders.add(hp.rawHeader);
        sanitizedHeader.push(hp.rawHeader);
        auditColumnLabels.push(hp.rawHeader || ('col_' + (c + 1)));
      }
    }

    const sanitizedRows = [sanitizedHeader];

    for (let r = 0; r < activeDataRows.length; r++) {
      const row = activeDataRows[r];
      const outRow = [];
      for (let c = 0; c < row.length; c++) {
        const cellRes = sanitizeText(row[c], { mode: mode, enabledRules: enabledRules }, state);
        outRow.push(cellRes.sanitizedText);
        totalMatches += cellRes.stats.totalMatches;
        const cats = Object.keys(cellRes.stats.byCategory);
        for (let k = 0; k < cats.length; k++) {
          const cat = cats[k];
          byCategory[cat] = (byCategory[cat] || 0) + cellRes.stats.byCategory[cat];
        }
        for (let f = 0; f < cellRes.findings.length; f++) {
          findings.push({
            row: r + 2,
            column: auditColumnLabels[c] || ('col_' + (c + 1)),
            ruleId: cellRes.findings[f].ruleId,
            category: cellRes.findings[f].category,
            token: cellRes.findings[f].token
          });
        }
      }
      sanitizedRows.push(outRow);
    }

    return {
      sanitizedCsv: serializeDelimited(sanitizedRows, delimiter),
      delimiter: delimiter,
      totalDataRows: dataRows.length,
      processedDataRows: activeDataRows.length,
      truncated: truncated,
      stats: {
        totalMatches: totalMatches,
        byCategory: byCategory
      },
      findings: findings,
      tokenMap: Object.assign({}, state.tokenToValue)
    };
  }

  /**
   * 100% synthetic sample CSV fixture with mathematically valid test IBANs & Luhn test cards.
   */
  const SAMPLE_CSV_FIXTURE = [
    'record_id,department,work_email,iban,test_card,us_ssn,uk_nino,eu_vat,phone,notes',
    'REC-101,Finance,alex.morgan@example.org,DE89 3704 0044 0532 0130 00,4111 1111 1111 1111,123-45-6789,JX123456C,DE123456789,+44 20 7946 0958,"Synthetic fixture: contact alex.morgan@example.org, server 192.168.10.42"',
    'REC-102,Operations,priya.nair@example.net,GB29 NWBK 6016 1331 9268 19,4242-4242-4242-4242,234-56-7890,AB123456A,NL123456789B01,+1 (415) 555-0192,"Wire verified for GB29 NWBK 6016 1331 9268 19; backup +49 30 901820"',
    'REC-103,International,tariq.haddad@example.com,JO94 CBJO 0010 0000 0000 0131 0003 02,5500 0000 0000 0004,345-67-8901,CE654321B,FRAB123456789,+962 6 555 0148,"Jordan IBAN synthetic test; ignore non-SSN 000-12-3456 and 666-12-3456"'
  ].join('\n');

  return {
    VERSION: '1.0.0',
    FREE_MAX_CSV_ROWS: FREE_MAX_CSV_ROWS,
    DETECTORS: DETECTORS,
    IBAN_LENGTHS: IBAN_LENGTHS,
    SAMPLE_CSV_FIXTURE: SAMPLE_CSV_FIXTURE,
    isValidLuhn: isValidLuhn,
    isValidIban: isValidIban,
    isValidUsSsn: isValidUsSsn,
    isValidIpv4: isValidIpv4,
    isValidUkNino: isValidUkNino,
    isValidEuVat: isValidEuVat,
    isValidPhone: isValidPhone,
    parseDelimited: parseDelimited,
    serializeDelimited: serializeDelimited,
    detectDelimiter: detectDelimiter,
    detectMatches: detectMatches,
    sanitizeText: sanitizeText,
    sanitizeCsv: sanitizeCsv
  };
}));
