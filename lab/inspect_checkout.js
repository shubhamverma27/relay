(() => {
  const list = (q, root = document) => Array.from(root.querySelectorAll(q));
  const attr = (e, k) => e.getAttribute(k) || '';
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
  const visible = e => {
    if (!e || e.hidden || e.disabled || e.readOnly) return false;
    if (e.type === 'hidden' || attr(e, 'aria-hidden') === 'true') return false;
    try {
      const cs = getComputedStyle(e);
      if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0) return false;
    } catch {}
    return !e.getClientRects || e.getClientRects().length > 0;
  };

  const labels = list('label');
  const hints = e => clean([
    e.id,
    e.name,
    attr(e, 'aria-label'),
    attr(e, 'data-testid'),
    attr(e, 'data-element'),
    e.placeholder,
    ...labels
      .filter(l => (e.id && attr(l, 'for') === e.id) || l.contains(e))
      .map(l => l.textContent)
  ].join(' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')).toLowerCase();

  function kind(e) {
    const tag = attr(e, 'autocomplete').toLowerCase().split(/\s+/).pop();
    const standard = {
      'cc-number': 'number',
      'cc-exp': 'expiry',
      'cc-csc': 'security',
      'cc-exp-month': 'month',
      'cc-exp-year': 'year',
      'cc-name': 'holder'
    };
    if (Object.hasOwnProperty.call(standard, tag)) return standard[tag];

    const s = hints(e);
    if (/\b(cvv2?|cvc2?|csc|cid|security code|card verification|verification code|card code)\b/.test(s)) return 'security';
    if (/\b(card (?:number|no|num)|cardnumber|cc\s*number|ccnum|credit card|debit card|pan|card pan)\b/.test(s)) return 'number';
    if (/\b(exp(?:iry|iration)?\s*month|month)\b/.test(s) && (e.tagName === 'SELECT' || /\b(exp|card|cc)\b/.test(s))) return 'month';
    if (/\b(exp(?:iry|iration)?\s*year|year)\b/.test(s) && (e.tagName === 'SELECT' || /\b(exp|card|cc)\b/.test(s))) return 'year';
    if (/\b(exp|expiry|expiration|valid\s*thru|mm\s*[/\-]?\s*yy(?:yy)?)\b/.test(s)) return 'expiry';
    if (/\b(name on card|cardholder|card holder|holder name|cc name)\b/.test(s)) return 'holder';
    return '';
  }

  function selector(e) {
    if (!e) return '';
    for (const k of ['id', 'name', 'data-testid', 'autocomplete']) {
      const v = attr(e, k);
      if (!v || !/^[A-Za-z0-9_:.[\] -]{1,120}$/.test(v)) continue;
      const sel = e.tagName.toLowerCase() + '[' + k + '="' + v + '"]';
      try {
        if (list(sel).length === 1) return sel;
      } catch {}
    }
    const path = [];
    while (e && e.tagName && e.tagName !== 'HTML') {
      const name = e.tagName.toLowerCase();
      if (!/^[a-z0-9-]+$/.test(name)) return '';
      let i = 1, n = e;
      while ((n = n.previousElementSibling)) {
        if (n.tagName === e.tagName) i++;
      }
      path.unshift(name + ':nth-of-type(' + i + ')');
      const full = path.join(' > ');
      try {
        if (list(full).length === 1) return full;
      } catch {}
      e = e.parentElement;
    }
    return '';
  }

  // Detect hosted payment iframes (cross-origin PCI fields).
  const iframeProviders = [
    ['stripe', /stripe\.(com|network)/i],
    ['razorpay', /razorpay\.com/i],
    ['adyen', /adyen\.com/i],
    ['braintree', /braintree(gateway|payments)?\.com/i],
    ['paypal', /paypal\.com/i],
    ['square', /squareup\.com|squarecdn\.com/i],
    ['checkout_com', /checkout\.com/i],
    ['payu', /payu\.(in|com)/i],
    ['cashfree', /cashfree\.com/i],
    ['worldpay', /worldpay\.com/i],
    ['shopify_payments', /shopifycs\.com/i],
    ['authorize_net', /authorize\.net/i]
  ];
  const paymentIframes = list('iframe').map(f => {
    const src = attr(f, 'src') + ' ' + attr(f, 'name') + ' ' + attr(f, 'title');
    const matched = iframeProviders.find(([, re]) => re.test(src));
    if (matched) return { provider: matched[0], title: clean(attr(f, 'title')).slice(0, 60) };
    if (/\b(card|payment|cvv|cvc|expir|checkout|secure\s*field|hosted\s*field)\b/i.test(src)) {
      return { provider: 'unknown_payment_iframe', title: clean(attr(f, 'title')).slice(0, 60) };
    }
    return null;
  }).filter(Boolean);

  // Collect visible inputs/selects (excluding checkboxes/radios/buttons/search).
  const fields = {};
  for (const e of list('input, select').filter(visible)) {
    const t = (e.type || '').toLowerCase();
    if (['checkbox', 'radio', 'submit', 'button', 'reset', 'image', 'file', 'search'].includes(t)) continue;
    const k = kind(e);
    if (k) (fields[k] ||= []).push(e);
  }

  const unique = k => fields[k]?.length === 1 ? fields[k][0] : null;
  const card = unique('number');
  const formGroup = card?.form || card?.closest('form') || null;
  const scope = formGroup || card?.closest('main, section, article, [role="form"], [class*="checkout"], [class*="payment"]') || document;
  const sameScope = e => {
    if (!e) return false;
    if (formGroup) return (e.form || e.closest('form')) === formGroup;
    return scope.contains(e);
  };

  const issues = [];
  const selectors = {};
  const fieldMeta = {};

  if (!card) {
    issues.push(fields.number ? 'ambiguous_number' : (paymentIframes.length ? 'iframe_payment_fields' : 'missing_number'));
  } else {
    selectors.number = selector(card);
    fieldMeta.number = { tag: card.tagName, placeholder: clean(card.placeholder).slice(0, 40) };
  }

  const sec = unique('security');
  if (!sec) {
    issues.push(fields.security ? 'ambiguous_security' : 'missing_security');
  } else if (card && !sameScope(sec)) {
    issues.push('security_outside_form');
  } else {
    selectors.security = selector(sec);
    fieldMeta.security = { tag: sec.tagName, maxLength: sec.maxLength > 0 ? sec.maxLength : null };
  }

  const exp = unique('expiry');
  const mon = unique('month');
  const yr = unique('year');
  let expiryMode = 'missing';
  if (exp && (!card || sameScope(exp))) {
    expiryMode = 'combined';
    selectors.expiry = selector(exp);
    const ph = clean(exp.placeholder);
    fieldMeta.expiry = {
      tag: exp.tagName,
      format: /yyyy/i.test(ph) ? 'MM/YYYY' : (/mm\s*yy$/i.test(ph.replace(/\s+/g, '')) ? 'MMYY' : 'MM/YY'),
      maxLength: exp.maxLength > 0 ? exp.maxLength : null
    };
  } else if (mon && yr && (!card || (sameScope(mon) && sameScope(yr)))) {
    expiryMode = 'split';
    selectors.month = selector(mon);
    selectors.year = selector(yr);
    fieldMeta.month = { tag: mon.tagName };
    fieldMeta.year = { tag: yr.tagName };
  } else {
    issues.push('missing_expiry');
  }

  const holder = unique('holder');
  if (holder && (!card || sameScope(holder))) {
    selectors.holder = selector(holder);
    fieldMeta.holder = { tag: holder.tagName, required: !!holder.required };
  }

  // Locate submit button within scope first, then page fallback if clear.
  const buttonSelector = 'button, input[type="submit"], [role="button"]';
  const title = b => clean(b.innerText || b.textContent || attr(b, 'aria-label') || attr(b, 'value'));
  const payPattern = /\b(pay(?:\s+now|\s+securely|\s+today)?|place(?:\s+your)?\s+order|complete(?:\s+purchase|\s+order|\s+payment)?|confirm(?:\s+payment|\s+order)?|buy\s+now|submit(?:\s+payment|\s+order)?|authorize|checkout|continue\s+to\s+pay|make\s+payment|proceed\s+to\s+pay)\b/i;

  let candidates = list(buttonSelector, scope).filter(e => visible(e) && (!formGroup || (e.form || e.closest('form')) === formGroup));
  let likely = candidates.filter(b => payPattern.test(title(b)));
  if (!likely.length && scope !== document) {
    likely = list(buttonSelector).filter(e => visible(e) && payPattern.test(title(e)));
  }
  if (!likely.length) {
    const typedSubmits = candidates.filter(b => (b.type || '').toLowerCase() === 'submit');
    if (typedSubmits.length === 1) likely = typedSubmits;
  }
  const submit = likely.length === 1 ? likely[0] : null;
  if (submit) {
    selectors.submit = selector(submit);
  } else {
    issues.push(likely.length > 1 ? 'multiple_submit_buttons' : 'missing_submit_button');
  }

  // Verify selectors are valid & non-empty.
  for (const [k, s] of Object.entries(selectors)) {
    if (!s && k !== 'holder') issues.push('unstable_selector_' + k);
  }

  // Cross-origin form action warning (reported clearly).
  let formAction = formGroup?.action || location.href;
  let crossOriginForm = false;
  try {
    crossOriginForm = new URL(formAction, location.href).origin !== location.origin;
  } catch {}

  // Universal currency & total extraction (never reads input values!).
  const currencyDefs = [
    ['INR', /(?:₹|INR\s*|Rs\.?\s*)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/ig],
    ['USD', /(?:US\$|\$|USD\s*)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/ig],
    ['EUR', /(?:€|EUR\s*)\s*([0-9][0-9.,]*)/ig],
    ['GBP', /(?:£|GBP\s*)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/ig],
    ['JPY', /(?:¥|JPY\s*)\s*([0-9][0-9,]*)/ig],
    ['CAD', /(?:CA\$|CAD\s*)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/ig],
    ['AUD', /(?:A\$|AUD\s*)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/ig],
    ['SGD', /(?:S\$|SGD\s*)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/ig]
  ];

  function parseNumber(raw) {
    let s = raw.replace(/\s/g, '');
    if (s.includes(',') && s.includes('.')) {
      if (s.lastIndexOf(',') > s.lastIndexOf('.')) {
        s = s.replace(/\./g, '').replace(',', '.');
      } else {
        s = s.replace(/,/g, '');
      }
    } else if (s.includes(',')) {
      const parts = s.split(',');
      s = parts[parts.length - 1].length === 2 ? s.replace(',', '.') : s.replace(/,/g, '');
    }
    const n = Number(s);
    return Number.isFinite(n) && n > 0 ? n : null;
  }

  function extractMoney(text) {
    const found = [];
    for (const [code, re] of currencyDefs) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) {
        const val = parseNumber(m[1]);
        if (val !== null) found.push({ currency: code, amount: val });
      }
    }
    return found;
  }

  const totalCandidates = [];
  if (submit) totalCandidates.push(...extractMoney(title(submit)));
  const summaryEls = list('[id],[class],[data-testid]').filter(e =>
    visible(e) &&
    /(?:^|[ _-])(?:order[_-]?total|grand[_-]?total|amount[_-]?payable|total[_-]?amount|total[_-]?due|checkout[_-]?total|cart[_-]?total)(?:$|[ _-])/i.test(
      e.id + ' ' + attr(e, 'class') + ' ' + attr(e, 'data-testid')
    )
  );
  for (const e of summaryEls) {
    totalCandidates.push(...extractMoney(e.innerText || e.textContent || ''));
  }
  const body = document.body?.innerText || '';
  for (const m of body.matchAll(/(?:order total|grand total|amount payable|total due|total amount|amount due|total)\s*[:\-]?\s*([₹$€£¥]|INR|USD|EUR|GBP|CAD|AUD|SGD|Rs\.?)\s*([0-9][0-9,.]*)/ig)) {
    totalCandidates.push(...extractMoney(m[1] + ' ' + m[2]));
  }

  const uniqTotals = [];
  const seenTotal = new Set();
  for (const item of totalCandidates) {
    const key = item.currency + ':' + item.amount.toFixed(2);
    if (!seenTotal.has(key)) {
      seenTotal.add(key);
      uniqTotals.push(item);
    }
  }
  const primaryTotal = uniqTotals.length === 1 ? uniqTotals[0] : (totalCandidates[0] || null);

  // Extract safe item/cart summary (never from form input values).
  const items = list('[itemprop="name"], [class*="product-title"], [class*="item-name"], [class*="cart-item"] h2, [class*="cart-item"] h3, main .line b')
    .filter(visible)
    .map(e => clean(e.textContent))
    .filter(s => s && s.length < 120);
  const itemSummary = [...new Set(items)].slice(0, 6).join(' · ') || clean(document.title).slice(0, 120);

  // Post-submit status / challenge heuristics (never reads input values).
  const bodyLower = body.slice(0, 8000).toLowerCase();
  const hasChallenge = /\b(3d\s*secure|3ds|one[- ]time password|\botp\b|verify your (?:card|identity|payment)|authentication required|enter the code sent|sms code|bank verification)\b/.test(bodyLower)
    || paymentIframes.some(f => /3ds|acs|challenge/i.test(f.title));
  const hasSuccess = /\b(payment (?:successful|succeeded|complete|completed|confirmed|received)|order (?:placed|confirmed|received|complete|completed|successful|has been placed)|thank you for your (?:order|purchase)|placed,\s*thank you|purchase complete|receipt\s*#|confirmation\s*#|order\s*#\s*[a-z0-9-]+|order\s*(?:id|number)\s*[:#]?\s*[a-z0-9-]+)\b/.test(bodyLower)
    || (/\/(order|receipt|confirmation|thank[-_]?you)\b/i.test(location.pathname) && /\b(thank you|placed|confirmed|order\s*#|receipt|paid with)\b/.test(bodyLower));
  const hasDecline = /\b(payment (?:declined|failed|error|unsuccessful)|card (?:was )?declined|insufficient funds|invalid card|expired card|do not honor|transaction failed|please try another card)\b/.test(bodyLower);

  // Extract safe receipt metadata when on a confirmation/order page.
  const orderMatch = body.match(/\b(?:order\s*(?:#|id|number|no\.?))\s*[:#]?\s*([A-Z0-9][A-Z0-9-]{4,32})\b/i);
  const headingEl = list('h1, h2, [class*="success"], [class*="confirm"]').find(e => visible(e) && /\b(order|payment|thank|confirmed|placed|declined|failed|verify|otp|3d)\b/i.test(e.innerText || ''));
  const statusHeading = headingEl ? clean(headingEl.innerText || headingEl.textContent).slice(0, 120) : '';

  return JSON.stringify({
    origin: location.origin,
    url: location.origin + location.pathname,
    title: clean(document.title).slice(0, 120),
    fields: Object.keys(fields),
    expiry_mode: expiryMode,
    selectors,
    field_meta: fieldMeta,
    issues,
    total_candidates: uniqTotals.slice(0, 4),
    amount: primaryTotal ? primaryTotal.amount : null,
    currency: primaryTotal ? primaryTotal.currency : null,
    item: itemSummary,
    button: submit ? title(submit).slice(0, 100) : '',
    form_action_origin: (() => { try { return new URL(formAction, location.href).origin; } catch { return ''; } })(),
    cross_origin_form: crossOriginForm,
    payment_iframes: paymentIframes,
    iframe_count: list('iframe').length,
    receipt: {
      order_id: orderMatch ? orderMatch[1] : null,
      heading: statusHeading || null
    },
    signals: {
      challenge: hasChallenge,
      success: hasSuccess,
      decline: hasDecline
    }
  });
})()
