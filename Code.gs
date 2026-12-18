/**
 * @fileoverview Main entry point, Gmail contextual trigger, BYOK Settings card,
 * and CardService UI builder for the PhishGuard Inspector Gmail Add-on.
 */

const MAX_DISPLAY_URLS_ = 10;
const MAX_URL_LABEL_CHARS_ = 85;

/**
 * Gmail contextual trigger executed when the user opens a message.
 * Runs fast local heuristics immediately and renders the initial inspection card.
 *
 * @param {Object} e - Google Workspace Add-on event object.
 * @return {GoogleAppsScript.Card_Service.Card[]}
 */
function onGmailMessageOpen(e) {
  try {
    const messageData = loadMessageFromEvent_(e);
    const heuristics = runLocalHeuristics(messageData);

    const card = buildPhishingCard_({
      messageId: e.gmail.messageId,
      messageData: messageData,
      heuristics: heuristics,
      vtResult: null,
      aiResult: null
    });

    return [card];
  } catch (err) {
    return [buildErrorCard_('Unable to inspect this email: ' + (err && err.message ? err.message : String(err)))];
  }
}

/**
 * Action handler for "Deep Scan URLs (VirusTotal)".
 * Queries VirusTotal v3 using the user's own saved API key and updates the card.
 *
 * @param {Object} e - Action callback event object.
 * @return {GoogleAppsScript.Card_Service.ActionResponse}
 */
function onScanUrlsAction(e) {
  try {
    const messageData = loadMessageFromEvent_(e);
    const heuristics = runLocalHeuristics(messageData);
    const previousAiResult = parseActionParamJson_(e, 'aiResultJson');

    const vtResult = checkUrlsWithVirusTotal(heuristics.extractedUrls);
    const updatedCard = buildPhishingCard_({
      messageId: e.gmail.messageId,
      messageData: messageData,
      heuristics: heuristics,
      vtResult: vtResult,
      aiResult: previousAiResult
    });

    let notificationMsg = 'VirusTotal scan complete.';
    if (!vtResult.ok) {
      notificationMsg = vtResult.error || 'VirusTotal scan encountered an error.';
    } else if (vtResult.results.length === 0) {
      notificationMsg = 'No HTTP/HTTPS URLs found to scan.';
    } else {
      const maliciousCount = vtResult.results.filter(function(r) { return r.malicious > 0; }).length;
      notificationMsg = maliciousCount > 0
        ? 'Warning: ' + maliciousCount + ' URL(s) flagged malicious by VirusTotal.'
        : 'VirusTotal scanned ' + vtResult.results.length + ' URL(s).';
    }

    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().updateCard(updatedCard))
      .setNotification(CardService.newNotification().setText(cleanNotificationText_(notificationMsg)))
      .build();
  } catch (err) {
    return buildActionErrorResponse_('VirusTotal scan failed: ' + (err && err.message ? err.message : String(err)));
  }
}

/**
 * Action handler for "AI Threat Analysis".
 * Calls Gemini SOC Analyst assessment using the user's own saved API key.
 *
 * @param {Object} e - Action callback event object.
 * @return {GoogleAppsScript.Card_Service.ActionResponse}
 */
function onAiAnalysisAction(e) {
  try {
    const messageData = loadMessageFromEvent_(e);
    const heuristics = runLocalHeuristics(messageData);
    const previousVtResult = parseActionParamJson_(e, 'vtResultJson');

    const aiResult = analyzeWithAI({
      messageId: e.gmail.messageId,
      from: messageData.from,
      replyTo: messageData.replyTo,
      subject: messageData.subject,
      body: messageData.plainBody || stripHtmlForAi_(messageData.htmlBody),
      extractedUrls: heuristics.extractedUrls
    });

    const updatedCard = buildPhishingCard_({
      messageId: e.gmail.messageId,
      messageData: messageData,
      heuristics: heuristics,
      vtResult: previousVtResult,
      aiResult: aiResult
    });

    const notificationMsg = aiResult.ok
      ? 'AI Threat Analysis complete: ' + aiResult.verdict + ' (' + aiResult.aiRiskScore + '/100).'
      : (aiResult.error || 'AI analysis could not complete.');

    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().updateCard(updatedCard))
      .setNotification(CardService.newNotification().setText(cleanNotificationText_(notificationMsg)))
      .build();
  } catch (err) {
    return buildActionErrorResponse_('AI analysis failed: ' + (err && err.message ? err.message : String(err)));
  }
}

/**
 * Opens the per-user BYOK Settings card (from universal menu or in-card button).
 *
 * @param {Object} e
 * @return {GoogleAppsScript.Card_Service.ActionResponse}
 */
function onOpenSettingsCard(e) {
  const settingsCard = buildSettingsCard_();
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().pushCard(settingsCard))
    .build();
}

/**
 * Saves the user's own API keys into UserProperties and refreshes the Settings card.
 *
 * @param {Object} e
 * @return {GoogleAppsScript.Card_Service.ActionResponse}
 */
function onSaveSettingsAction(e) {
  const formInput = (e && e.formInput) || {};
  const vtInput = formInput.vtApiKey || '';
  const geminiInput = formInput.geminiApiKey || '';

  const before = getUserApiKeyStatus();
  if (!String(vtInput).trim() && !String(geminiInput).trim()) {
    return buildActionErrorResponse_('Enter at least one API key before saving.');
  }

  const after = saveUserApiKeys(vtInput, geminiInput);
  if (!after.hasVtKey && !after.hasGeminiKey && !before.hasVtKey && !before.hasGeminiKey) {
    return buildActionErrorResponse_('Invalid or placeholder API key. Paste your real key from AI Studio or VirusTotal.');
  }

  const updatedCard = buildSettingsCard_();

  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(updatedCard))
    .setNotification(CardService.newNotification().setText(cleanNotificationText_('Your API keys were saved privately for your account.')))
    .build();
}

/**
 * Clears the current user's saved API keys from UserProperties.
 *
 * @param {Object} e
 * @return {GoogleAppsScript.Card_Service.ActionResponse}
 */
function onClearSettingsAction(e) {
  clearUserApiKeys();
  const updatedCard = buildSettingsCard_();

  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(updatedCard))
    .setNotification(CardService.newNotification().setText(cleanNotificationText_('Saved API keys cleared for your account.')))
    .build();
}

/**
 * Builds the BYOK API Keys Settings Card.
 *
 * @return {GoogleAppsScript.Card_Service.Card}
 * @private
 */
function buildSettingsCard_() {
  const status = getUserApiKeyStatus();

  const statusSection = CardService.newCardSection()
    .setHeader('Your Private Key Status (BYOK)')
    .addWidget(
      CardService.newTextParagraph().setText(
        '<b>VirusTotal API Key:</b> ' + (status.hasVtKey ? 'Configured ✅' : 'Not set ⚠️') +
        '<br><b>Gemini API Key:</b> ' + (status.hasGeminiKey ? 'Configured ✅' : 'Not set ⚠️') +
        '<br><br><i>Keys are stored privately per user in Google UserProperties. ' +
        'Local heuristic scanning works without any API keys.</i>'
      )
    );

  const vtInputWidget = CardService.newTextInput()
    .setFieldName('vtApiKey')
    .setTitle('VirusTotal API Key (optional)')
    .setHint('Get a free key at virustotal.com (leave blank to keep existing)');

  const geminiInputWidget = CardService.newTextInput()
    .setFieldName('geminiApiKey')
    .setTitle('Gemini API Key (optional)')
    .setHint('Get a free key at aistudio.google.com/apikey (leave blank to keep existing)');

  const saveAction = CardService.newAction()
    .setFunctionName('onSaveSettingsAction')
    .setLoadIndicator(CardService.LoadIndicator.SPINNER);

  const clearAction = CardService.newAction()
    .setFunctionName('onClearSettingsAction')
    .setLoadIndicator(CardService.LoadIndicator.SPINNER);

  const formSection = CardService.newCardSection()
    .setHeader('Update Your Keys')
    .addWidget(vtInputWidget)
    .addWidget(geminiInputWidget)
    .addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('Save API Keys')
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            .setOnClickAction(saveAction)
        )
        .addButton(
          CardService.newTextButton()
            .setText('Clear Saved Keys')
            .setOnClickAction(clearAction)
        )
    );

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('API Keys Settings')
        .setSubtitle('Bring Your Own Keys (Private per User)')
    )
    .addSection(statusSection)
    .addSection(formSection)
    .build();
}

/**
 * Extracts message metadata and bodies using the scoped Gmail event token.
 *
 * @param {Object} e
 * @return {{from: string, replyTo: string, subject: string, plainBody: string, htmlBody: string}}
 * @private
 */
function loadMessageFromEvent_(e) {
  if (!e || !e.gmail || !e.gmail.accessToken || !e.gmail.messageId) {
    throw new Error('Missing Gmail message context.');
  }

  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  const message = GmailApp.getMessageById(e.gmail.messageId);
  if (!message) {
    throw new Error('Message could not be loaded.');
  }

  return {
    from: message.getFrom() || '',
    replyTo: getHeaderSafely_(message, 'Reply-To') || message.getReplyTo() || '',
    authResults: getHeaderSafely_(message, 'Authentication-Results'),
    subject: message.getSubject() || '',
    plainBody: message.getPlainBody() || '',
    htmlBody: message.getBody() || ''
  };
}

/**
 * Safely reads a specific email header if supported by GmailMessage.
 *
 * @param {GoogleAppsScript.Gmail.GmailMessage} message
 * @param {string} headerName
 * @return {string}
 * @private
 */
function getHeaderSafely_(message, headerName) {
  try {
    if (typeof message.getHeader === 'function') {
      return message.getHeader(headerName) || '';
    }
  } catch (ignored) {
    // Fallback to standard getters
  }
  return '';
}

/**
 * Builds the main CardService UI displaying risk score, heuristic flags,
 * extracted URLs, action buttons, and optional VirusTotal / AI results.
 *
 * @param {Object} state
 * @return {GoogleAppsScript.Card_Service.Card}
 * @private
 */
function buildPhishingCard_(state) {
  const heuristics = state.heuristics;
  const messageData = state.messageData;
  const vtResult = state.vtResult;
  const aiResult = state.aiResult;

  const badge = computeRiskBadge_(heuristics, vtResult, aiResult);

  const builder = CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle(badge.label)
        .setSubtitle('Combined Risk Score: ' + badge.score + '/100 (Local: ' + heuristics.score + ')')
    );

  // Section 1: Message Summary
  const summarySection = CardService.newCardSection().setHeader('Message Overview');
  summarySection.addWidget(
    CardService.newTextParagraph().setText(
      '<b>From:</b> ' + escapeHtml_(truncateText_(messageData.from || '(unknown)', 120)) +
      '<br><b>Reply-To:</b> ' + escapeHtml_(truncateText_(messageData.replyTo || '(same / none)', 120)) +
      '<br><b>Subject:</b> ' + escapeHtml_(truncateText_(messageData.subject || '(no subject)', 140))
    )
  );
  builder.addSection(summarySection);

  // Section 2: Local Heuristic Flags
  const flagsSection = CardService.newCardSection()
    .setHeader('Local Heuristic Flags (' + heuristics.flags.length + ')');

  if (heuristics.flags.length === 0) {
    flagsSection.addWidget(
      CardService.newTextParagraph().setText('No suspicious heuristic indicators detected.')
    );
  } else {
    heuristics.flags.forEach(function(flag) {
      flagsSection.addWidget(
        CardService.newTextParagraph().setText('• ' + escapeHtml_(flag))
      );
    });
  }
  builder.addSection(flagsSection);

  // Section 3: Extracted URLs
  const urls = heuristics.extractedUrls || [];
  const urlsSection = CardService.newCardSection()
    .setHeader('Extracted URLs (' + urls.length + ')');

  if (urls.length === 0) {
    urlsSection.addWidget(
      CardService.newTextParagraph().setText('No HTTP/HTTPS links found in this message.')
    );
  } else {
    const displayedUrls = urls.slice(0, MAX_DISPLAY_URLS_);
    displayedUrls.forEach(function(url, index) {
      urlsSection.addWidget(
        CardService.newTextParagraph().setText(
          '<b>' + (index + 1) + '.</b> ' + escapeHtml_(truncateText_(url, MAX_URL_LABEL_CHARS_))
        )
      );
    });
    if (urls.length > MAX_DISPLAY_URLS_) {
      urlsSection.addWidget(
        CardService.newTextParagraph().setText(
          '<i>...and ' + (urls.length - MAX_DISPLAY_URLS_) + ' more URL(s).</i>'
        )
      );
    }
  }
  builder.addSection(urlsSection);

  // Section 4: VirusTotal Deep Scan Results (rendered after button click)
  if (vtResult) {
    builder.addSection(buildVirusTotalSection_(vtResult));
  }

  // Section 5: AI Threat Analysis Results (rendered after button click)
  if (aiResult) {
    builder.addSection(buildAiSection_(aiResult));
  }

  // Section 6: Interactive Security Actions
  builder.addSection(buildActionsSection_(state));

  return builder.build();
}

/**
 * Builds the VirusTotal results CardSection.
 *
 * @param {Object} vtResult
 * @return {GoogleAppsScript.Card_Service.CardSection}
 * @private
 */
function buildVirusTotalSection_(vtResult) {
  const section = CardService.newCardSection().setHeader('VirusTotal URL Scan (Top 3)');

  if (!vtResult.ok && vtResult.error) {
    section.addWidget(
      CardService.newTextParagraph().setText('<b>Notice:</b> ' + escapeHtml_(vtResult.error))
    );
    if (vtResult.missingKey) {
      addMissingKeyButton_(section);
    }
  }

  const items = vtResult.results || [];
  if (items.length === 0) {
    if (vtResult.ok) {
      section.addWidget(
        CardService.newTextParagraph().setText('No URLs available to scan.')
      );
    }
    return section;
  }

  items.forEach(function(item) {
    let icon = '⚪';
    if (item.status === 'malicious') {
      icon = '🔴';
    } else if (item.status === 'suspicious') {
      icon = '🟡';
    } else if (item.status === 'clean') {
      icon = '🟢';
    } else if (item.status === 'queued') {
      icon = '⏳';
    }

    const cacheTag = item.cached ? ' (cached)' : '';
    section.addWidget(
      CardService.newTextParagraph().setText(
        icon + ' <b>' + escapeHtml_(item.status.toUpperCase() + cacheTag) + '</b><br>' +
        escapeHtml_(truncateText_(item.url, MAX_URL_LABEL_CHARS_)) + '<br>' +
        '<i>' + escapeHtml_(item.detail) + '</i>'
      )
    );
  });

  return section;
}

/**
 * Builds the Gemini AI Threat Analysis CardSection.
 *
 * @param {Object} aiResult
 * @return {GoogleAppsScript.Card_Service.CardSection}
 * @private
 */
function buildAiSection_(aiResult) {
  const section = CardService.newCardSection().setHeader('AI Threat Analysis (SOC Triage)');

  if (!aiResult.ok) {
    section.addWidget(
      CardService.newTextParagraph().setText('<b>Notice:</b> ' + escapeHtml_(aiResult.error || 'AI analysis failed.'))
    );
    if (aiResult.missingKey) {
      addMissingKeyButton_(section);
    }
    return section;
  }

  let icon = '🟢';
  if (aiResult.verdict === 'Phishing' || aiResult.aiRiskScore >= 60) {
    icon = '🔴';
  } else if (aiResult.verdict === 'Suspicious' || aiResult.aiRiskScore >= 25) {
    icon = '🟡';
  }

  const cacheTag = aiResult.cached ? ' (cached)' : '';
  const modelLine = aiResult.model ? ('<br><i>Model: ' + escapeHtml_(aiResult.model) + '</i>') : '';
  section.addWidget(
    CardService.newTextParagraph().setText(
      icon + ' <b>Verdict:</b> ' + escapeHtml_(aiResult.verdict + cacheTag) +
      ' (<b>Score:</b> ' + escapeHtml_(String(aiResult.aiRiskScore)) + '/100)<br>' +
      '<b>Reasoning:</b> ' + escapeHtml_(aiResult.reasoning) +
      modelLine
    )
  );

  return section;
}

/**
 * Adds a direct inline button to open the BYOK Settings card when a key is missing.
 *
 * @param {GoogleAppsScript.Card_Service.CardSection} section
 * @private
 */
function addMissingKeyButton_(section) {
  section.addWidget(
    CardService.newButtonSet().addButton(
      CardService.newTextButton()
        .setText('Configure API Keys Now')
        .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        .setOnClickAction(
          CardService.newAction().setFunctionName('onOpenSettingsCard')
        )
    )
  );
}

/**
 * Builds the interactive action buttons section while preserving prior tool state.
 *
 * @param {Object} state
 * @return {GoogleAppsScript.Card_Service.CardSection}
 * @private
 */
function buildActionsSection_(state) {
  const sharedParams = {
    messageId: String(state.messageId || '')
  };

  if (state.vtResult) {
    sharedParams.vtResultJson = JSON.stringify(compactVtResultForParam_(state.vtResult));
  }
  if (state.aiResult) {
    sharedParams.aiResultJson = JSON.stringify(compactAiResultForParam_(state.aiResult));
  }

  const scanUrlsAction = CardService.newAction()
    .setFunctionName('onScanUrlsAction')
    .setLoadIndicator(CardService.LoadIndicator.SPINNER)
    .setParameters(sharedParams);

  const aiAnalysisAction = CardService.newAction()
    .setFunctionName('onAiAnalysisAction')
    .setLoadIndicator(CardService.LoadIndicator.SPINNER)
    .setParameters(sharedParams);

  const settingsAction = CardService.newAction()
    .setFunctionName('onOpenSettingsCard');

  const scanButton = CardService.newTextButton()
    .setText('Deep Scan URLs (VirusTotal)')
    .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
    .setOnClickAction(scanUrlsAction);

  const aiButton = CardService.newTextButton()
    .setText('AI Threat Analysis')
    .setOnClickAction(aiAnalysisAction);

  const settingsButton = CardService.newTextButton()
    .setText('API Keys Settings (BYOK)')
    .setOnClickAction(settingsAction);

  return CardService.newCardSection()
    .setHeader('Deep Inspection Tools')
    .addWidget(
      CardService.newButtonSet()
        .addButton(scanButton)
        .addButton(aiButton)
        .addButton(settingsButton)
    );
}

/**
 * Computes the overall risk badge combining local heuristics and external tool results.
 *
 * @param {Object} heuristics
 * @param {Object|null} vtResult
 * @param {Object|null} aiResult
 * @return {{label: string, score: number}}
 * @private
 */
function computeRiskBadge_(heuristics, vtResult, aiResult) {
  let effectiveScore = Number(heuristics && heuristics.score ? heuristics.score : 0);

  if (vtResult && vtResult.ok && Array.isArray(vtResult.results)) {
    const hasMalicious = vtResult.results.some(function(r) { return r.malicious > 0; });
    const hasSuspicious = vtResult.results.some(function(r) { return r.suspicious > 0; });
    if (hasMalicious) {
      effectiveScore = Math.max(effectiveScore, 85);
    } else if (hasSuspicious) {
      effectiveScore = Math.max(effectiveScore, 50);
    }
  }

  if (aiResult && aiResult.ok) {
    if (typeof aiResult.aiRiskScore === 'number') {
      effectiveScore = Math.max(effectiveScore, aiResult.aiRiskScore);
    }
    if (aiResult.verdict === 'Phishing') {
      effectiveScore = Math.max(effectiveScore, 75);
    }
  }

  effectiveScore = Math.min(100, Math.max(0, effectiveScore));

  if (effectiveScore >= 60) {
    return { label: 'High Risk 🔴', score: effectiveScore };
  }
  if (effectiveScore >= 25) {
    return { label: 'Suspicious 🟡', score: effectiveScore };
  }
  return { label: 'Safe 🟢', score: effectiveScore };
}

/**
 * Builds a fallback error card if contextual inspection fails.
 *
 * @param {string} errorMessage
 * @return {GoogleAppsScript.Card_Service.Card}
 * @private
 */
function buildErrorCard_(errorMessage) {
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('PhishGuard Inspector'))
    .addSection(
      CardService.newCardSection().addWidget(
        CardService.newTextParagraph().setText('<b>Error:</b> ' + escapeHtml_(errorMessage))
      )
    )
    .build();
}

/**
 * Builds an ActionResponse notification for action handler failures.
 *
 * @param {string} errorMessage
 * @return {GoogleAppsScript.Card_Service.ActionResponse}
 * @private
 */
function buildActionErrorResponse_(errorMessage) {
  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText(cleanNotificationText_(errorMessage)))
    .build();
}

/**
 * Sanitizes and truncates notification banner text for CardService RPC limits.
 *
 * @param {string} message
 * @return {string}
 * @private
 */
function cleanNotificationText_(message) {
  const cleaned = String(message || '')
    .replace(/[\r\n\t\u0000-\u001F\u007F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return truncateText_(cleaned, 160);
}

/**
 * Safely parses a JSON string stored in CardService action parameters.
 *
 * @param {Object} e
 * @param {string} key
 * @return {Object|null}
 * @private
 */
function parseActionParamJson_(e, key) {
  try {
    const raw = e && e.parameters && e.parameters[key];
    if (!raw) {
      return null;
    }
    return JSON.parse(raw);
  } catch (ignored) {
    return null;
  }
}

/**
 * Compacts VirusTotal results safely without breaking JSON structure.
 *
 * @param {Object} vtResult
 * @return {Object}
 * @private
 */
function compactVtResultForParam_(vtResult) {
  return {
    ok: Boolean(vtResult.ok),
    missingKey: Boolean(vtResult.missingKey),
    error: vtResult.error ? truncateText_(vtResult.error, 200) : undefined,
    results: Array.isArray(vtResult.results)
      ? vtResult.results.slice(0, 3).map(function(r) {
          return {
            url: truncateText_(r.url, 150),
            status: r.status,
            malicious: r.malicious,
            suspicious: r.suspicious,
            harmless: r.harmless,
            undetected: r.undetected,
            cached: Boolean(r.cached),
            detail: truncateText_(r.detail, 150)
          };
        })
      : []
  };
}

/**
 * Compacts AI analysis results safely without breaking JSON structure.
 *
 * @param {Object} aiResult
 * @return {Object}
 * @private
 */
function compactAiResultForParam_(aiResult) {
  return {
    ok: Boolean(aiResult.ok),
    missingKey: Boolean(aiResult.missingKey),
    cached: Boolean(aiResult.cached),
    aiRiskScore: aiResult.aiRiskScore,
    verdict: aiResult.verdict,
    model: aiResult.model ? truncateText_(aiResult.model, 40) : undefined,
    reasoning: aiResult.reasoning ? truncateText_(aiResult.reasoning, 500) : undefined,
    error: aiResult.error ? truncateText_(aiResult.error, 200) : undefined
  };
}

/**
 * Escapes HTML/XML special characters so dynamic strings never break CardService rendering.
 *
 * @param {string} str
 * @return {string}
 */
function escapeHtml_(str) {
  if (str === null || str === undefined) {
    return '';
  }
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Truncates long strings cleanly for CardService display and parameter bounds.
 *
 * @param {string} str
 * @param {number} maxLen
 * @return {string}
 * @private
 */
function truncateText_(str, maxLen) {
  const s = String(str || '');
  if (s.length <= maxLen) {
    return s;
  }
  return s.slice(0, Math.max(0, maxLen - 3)) + '...';
}

/**
 * Strips HTML tags from an email HTML body as a fallback when plainBody is empty.
 *
 * @param {string} html
 * @return {string}
 * @private
 */
function stripHtmlForAi_(html) {
  return String(html || '')
    .slice(0, 60000)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<head[\s\S]*?<\/head>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}
