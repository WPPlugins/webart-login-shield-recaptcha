/* global jQuery, lgreAdmin, tb_show, tb_remove */
(function ($) {
    'use strict';

    var recaptchaKeySaveScrollStorageKey = 'lgreRecaptchaKeySaveScroll';
    var shouldScrollToRecaptchaSettings = false;

    try {
        shouldScrollToRecaptchaSettings = window.sessionStorage.getItem(recaptchaKeySaveScrollStorageKey) === '1';

        if (shouldScrollToRecaptchaSettings) {
            window.sessionStorage.removeItem(recaptchaKeySaveScrollStorageKey);

            if ('scrollRestoration' in window.history) {
                window.history.scrollRestoration = 'manual';
            }

            window.scrollTo(0, 0);
        }
    } catch (e) {
        shouldScrollToRecaptchaSettings = false;
    }

    $(function () {

        var $loginProtectRows   = $('.lgre-login-protect-row');
        var $loginProtectFields = $('.lgre-login-protect-field');

        var $recaptchaCheckbox    = $('#lgre_recaptcha_enabled');
        var $loginProtectCheckbox = $('#lgre_login_protect_enabled');

        var $advancedSectionCheckbox = $('#lgre_advanced_section_enabled');
        var $advancedRows            = $('.lgre-advanced-row');

        var $advLoginSlugInput   = $('#lgre_adv_login_url_slug');
        var $advProtectSlugInput = $('#lgre_adv_protect_default_slug');

        var $ipBlocklistCheckbox = $('#lgre_ip_blocklist_enabled');
        var $ipBlocklistRows     = $('.lgre-ip-blocklist-row');
        var $ipBlocklistFields   = $('.lgre-ip-blocklist-field');
        var $ipBlocklistTextarea = $('#lgre_ip_blocklist');

        var $settingsForm = $('#lgre-settings-form');

        var settings = (typeof window.lgreAdmin === 'object' && window.lgreAdmin) ? window.lgreAdmin : {};
        var loginProtectDefault = (settings && typeof settings.loginProtectDefault === 'object' && settings.loginProtectDefault) ? settings.loginProtectDefault : null;
        var advancedLogin = (settings && typeof settings.advancedLogin === 'object' && settings.advancedLogin) ? settings.advancedLogin : null;

        var recaptchaVerify = (settings && typeof settings.recaptchaVerify === 'object' && settings.recaptchaVerify) ? settings.recaptchaVerify : null;
        var ajaxUrl = (settings && typeof settings.ajaxUrl === 'string' && settings.ajaxUrl) ? settings.ajaxUrl : '';
        var nonce = (settings && typeof settings.nonce === 'string' && settings.nonce) ? settings.nonce : '';

        function getText(obj, key, fallback) {
            if (obj && typeof obj[key] === 'string' && obj[key] !== '') {
                return obj[key];
            }
            return fallback;
        }

        var recaptchaKeySaveSubmitRequested = false;

        function markRecaptchaKeySaveSubmit() {
            recaptchaKeySaveSubmitRequested = true;
        }

        function storeRecaptchaKeySaveScrollRequest(e) {
            if (!recaptchaKeySaveSubmitRequested) {
                return;
            }

            recaptchaKeySaveSubmitRequested = false;

            if (e && e.isDefaultPrevented()) {
                return;
            }

            try {
                window.sessionStorage.setItem(recaptchaKeySaveScrollStorageKey, '1');
            } catch (err) {
                return;
            }
        }

        function scrollToRecaptchaSettingsAfterKeySave() {
            if (!shouldScrollToRecaptchaSettings) {
                return;
            }

            var target = document.getElementById('lgre-recaptcha-settings');
            if (!target) {
                return;
            }

            window.scrollTo(0, 0);

            window.setTimeout(function () {
                var adminBar = document.getElementById('wpadminbar');
                var adminBarHeight = adminBar ? adminBar.offsetHeight : 0;
                var targetTop = target.getBoundingClientRect().top + window.pageYOffset - adminBarHeight - 16;

                $('html, body').stop(true).animate(
                    { scrollTop: Math.max(0, targetTop) },
                    700
                );
            }, 300);
        }

        var $protectRestCheckbox   = $('#lgre_protect_rest');
        var $protectXmlrpcCheckbox = $('#lgre_protect_xmlrpc');

        function getHiddenFieldByName(name) {
            if (!$settingsForm.length) {
                return $();
            }
            return $settingsForm.find('input[type="hidden"][name="' + name + '"]').first();
        }

        function syncLoginProtectOptionalCheckboxes(isEnabled) {
            var pairs = [
                { name: 'lgre_protect_rest', cb: $protectRestCheckbox },
                { name: 'lgre_protect_xmlrpc', cb: $protectXmlrpcCheckbox }
            ];

            for (var i = 0; i < pairs.length; i++) {
                var p = pairs[i];
                if (!p.cb || !p.cb.length) {
                    continue;
                }

                var $hidden = getHiddenFieldByName(p.name);
                if (!$hidden.length) {
                    continue;
                }

                $hidden.prop('disabled', false);

                if (isEnabled) {
                    $hidden.val('0');
                } else {
                    $hidden.val(p.cb.is(':checked') ? '1' : '0');
                }
            }
        }

        function updateLoginProtectFields(isEnabled) {
            if (isEnabled) {
                $loginProtectFields.prop('disabled', false);
                $loginProtectRows.removeClass('lgre-login-protect-disabled');
            } else {
                $loginProtectFields.prop('disabled', true);
                $loginProtectRows.addClass('lgre-login-protect-disabled');
            }

            syncLoginProtectOptionalCheckboxes(isEnabled);
        }

        function generateRandomSuffix() {
            return String(Math.floor(Math.random() * 10000));
        }

        function isAdvancedEnabled() {
            return $advancedSectionCheckbox.length && $advancedSectionCheckbox.is(':checked');
        }

        function isIpBlocklistEnabled() {
            return $ipBlocklistCheckbox.length && $ipBlocklistCheckbox.is(':checked');
        }

        function detectAdminLang() {
            var docLang = '';
            if (document && document.documentElement && typeof document.documentElement.lang === 'string') {
                docLang = String(document.documentElement.lang || '').toLowerCase();
            }

            var navLang = '';
            if (navigator && typeof navigator.language === 'string') {
                navLang = String(navigator.language || '').toLowerCase();
            }

            return docLang || navLang || 'en';
        }

        function detectLoginPrefix() {
            var lang = detectAdminLang();

            var expected = (lang.indexOf('pl') === 0) ? 'bezpieczne-logowanie-' : 'secure-login-';

            if (advancedLogin && typeof advancedLogin.defaultSlugPrefix === 'string' && advancedLogin.defaultSlugPrefix !== '') {
                var provided = advancedLogin.defaultSlugPrefix;
                if (
                    (expected.indexOf('bezpieczne-') === 0 && provided.indexOf('bezpieczne-') === 0) ||
                    (expected.indexOf('secure-') === 0 && provided.indexOf('secure-') === 0)
                ) {
                    return provided;
                }
            }

            return expected;
        }

        function getDefaultProtectSlug() {
            if (advancedLogin && typeof advancedLogin.defaultRedirectSlug === 'string' && advancedLogin.defaultRedirectSlug !== '') {
                return advancedLogin.defaultRedirectSlug;
            }
            return '404';
        }

        function ensureAdvancedDefaultsIfEmpty() {
            if ($advLoginSlugInput.length) {
                if ($.trim($advLoginSlugInput.val()) === '') {
                    $advLoginSlugInput.val(detectLoginPrefix() + generateRandomSuffix());
                }
            }

            if ($advProtectSlugInput.length) {
                if ($.trim($advProtectSlugInput.val()) === '') {
                    $advProtectSlugInput.val(getDefaultProtectSlug());
                }
            }
        }

        function removeAdvancedHiddenClones() {
            $('#lgre_adv_login_url_slug__hidden_clone').remove();
            $('#lgre_adv_protect_default_slug__hidden_clone').remove();
        }

        function removeIpBlocklistHiddenClones() {
            $('#lgre_ip_blocklist__hidden_clone').remove();
        }

        function ensureHiddenCloneForDisabledInput($input, cloneId) {
            if (!$settingsForm.length || !$input.length) {
                return;
            }

            var name = $input.attr('name');
            if (!name) {
                return;
            }

            var value = $input.val();
            var $existing = $('#' + cloneId);

            if ($existing.length) {
                $existing.val(value);
                return;
            }

            $('<input />', {
                type: 'hidden',
                id: cloneId,
                name: name,
                value: value
            }).appendTo($settingsForm);
        }

        function syncAdvancedSectionFields() {
            var enabled = isAdvancedEnabled();

            if ($advancedRows.length) {
                $advancedRows.toggleClass('lgre-advanced-disabled', !enabled);
            }

            if ($advLoginSlugInput.length) {
                $advLoginSlugInput.prop('disabled', !enabled);
            }
            if ($advProtectSlugInput.length) {
                $advProtectSlugInput.prop('disabled', !enabled);
            }

            if (enabled) {
                ensureAdvancedDefaultsIfEmpty();
                removeAdvancedHiddenClones();
            }
        }

        function syncIpBlocklistFields() {
            var enabled = isIpBlocklistEnabled();

            if ($ipBlocklistRows.length) {
                $ipBlocklistRows.toggleClass('lgre-ip-blocklist-disabled', !enabled);
            }

            if ($ipBlocklistFields.length) {
                $ipBlocklistFields.prop('disabled', !enabled);
            } else if ($ipBlocklistTextarea.length) {
                $ipBlocklistTextarea.prop('disabled', !enabled);
            }

            if (enabled) {
                removeIpBlocklistHiddenClones();
            }
        }

        function validateAdvancedBeforeSubmit(e) {
            removeAdvancedHiddenClones();
            removeIpBlocklistHiddenClones();

            if (!isAdvancedEnabled()) {
                ensureHiddenCloneForDisabledInput($advLoginSlugInput, 'lgre_adv_login_url_slug__hidden_clone');
                ensureHiddenCloneForDisabledInput($advProtectSlugInput, 'lgre_adv_protect_default_slug__hidden_clone');
            } else {
                var loginSlug = $advLoginSlugInput.length ? $.trim($advLoginSlugInput.val()) : '';
                var protectSlug = $advProtectSlugInput.length ? $.trim($advProtectSlugInput.val()) : '';

                if (loginSlug === '' || protectSlug === '') {
                    e.preventDefault();

                    var msg = getText(
                        advancedLogin,
                        'validationRequired',
                        'Both fields are required when Advanced is enabled.'
                    );

                    window.alert(msg);
                    return;
                }
            }

            if (!isIpBlocklistEnabled()) {
                ensureHiddenCloneForDisabledInput($ipBlocklistTextarea, 'lgre_ip_blocklist__hidden_clone');
            }
        }

        function bindCopyLoginUrlButton() {
            $(document).on('click', '.lgre-copy-login-url', function (e) {
                e.preventDefault();

                var $button    = $(this);
                var loginUrl   = $button.data('login-url');
                var successMsg = (advancedLogin && advancedLogin.copySuccess) || 'Copied.';
                var errorMsg   = (advancedLogin && advancedLogin.copyError) || 'Could not copy.';

                if (!loginUrl) {
                    window.alert(errorMsg);
                    return;
                }

                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(loginUrl).then(
                        function () { window.alert(successMsg); },
                        function () { window.alert(errorMsg); }
                    );
                    return;
                }

                var tempInput = $('<input type="text" readonly />')
                    .css({ position: 'absolute', left: '-9999px', top: '0' })
                    .val(loginUrl)
                    .appendTo('body');

                tempInput[0].select();

                try {
                    document.execCommand('copy');
                    window.alert(successMsg);
                } catch (err) {
                    window.alert(errorMsg);
                }

                tempInput.remove();
            });
        }

        if ($loginProtectCheckbox.length) {
            updateLoginProtectFields($loginProtectCheckbox.is(':checked'));

            $loginProtectCheckbox.on('change', function () {
                var enabled = $(this).is(':checked');
                updateLoginProtectFields(enabled);

                if (enabled && loginProtectDefault) {
                    var $maxAttempts = $('#lgre_login_protect_max_attempts');
                    var $timeWindow  = $('#lgre_login_protect_time_window');
                    var $lockoutTime = $('#lgre_login_protect_lockout_time');

                    if ($.trim($maxAttempts.val()) === '') {
                        $maxAttempts.val(loginProtectDefault.maxAttempts);
                    }
                    if ($.trim($timeWindow.val()) === '') {
                        $timeWindow.val(loginProtectDefault.timeWindow);
                    }
                    if ($.trim($lockoutTime.val()) === '') {
                        $lockoutTime.val(loginProtectDefault.lockoutTime);
                    }
                }
            });
        }

        if ($advancedSectionCheckbox.length) {
            syncAdvancedSectionFields();
            $advancedSectionCheckbox.on('change', syncAdvancedSectionFields);
        }

        if ($ipBlocklistCheckbox.length) {
            syncIpBlocklistFields();
            $ipBlocklistCheckbox.on('change', syncIpBlocklistFields);
        }

        if ($settingsForm.length) {
            $settingsForm.on('submit', validateAdvancedBeforeSubmit);
            $settingsForm.on('submit', storeRecaptchaKeySaveScrollRequest);
        }

        $('#lgre-recaptcha-save-keys, #lgre-recaptcha-v3-save-keys').on('click', markRecaptchaKeySaveSubmit);

        scrollToRecaptchaSettingsAfterKeySave();
        bindCopyLoginUrlButton();

        var $unavailableTriggers = $('.lgre-form-protection-unavailable-trigger');

        function closeDependencyTooltips() {
            $unavailableTriggers.each(function () {
                var $trigger = $(this);
                var tooltip = document.getElementById($trigger.attr('aria-controls'));
                $trigger.attr('aria-expanded', 'false').removeAttr('aria-describedby');
                if (tooltip) {
                    tooltip.hidden = true;
                }
            });
        }

        $unavailableTriggers.on('click', function () {
            var $trigger = $(this);
            var tooltipId = $trigger.attr('aria-controls');
            var tooltip = document.getElementById(tooltipId);
            var shouldOpen = $trigger.attr('aria-expanded') !== 'true';

            closeDependencyTooltips();
            if (shouldOpen && tooltip) {
                tooltip.hidden = false;
                $trigger.attr('aria-expanded', 'true').attr('aria-describedby', tooltipId);
            }
        });

        if ($unavailableTriggers.length) {
            $(document).on('click', function (event) {
                if (!$(event.target).closest('.lgre-form-protection-unavailable').length) {
                    closeDependencyTooltips();
                }
            });
            $(document).on('keydown', function (event) {
                if (event.key === 'Escape') {
                    closeDependencyTooltips();
                }
            });
            $unavailableTriggers.on('blur', closeDependencyTooltips);
        }

        var $elementorLoginToggle = $('#lgre_elementor_login_recaptcha_enabled');
        var $elementorFormsToggle = $('#lgre_elementor_forms_recaptcha_enabled');
        var $logoutUrlField       = $('#lgre_logout_redirect_url');
        var $recaptchaWhitelistField = $('#lgre_recaptcha_whitelist');
        var $elementorLoginAlign  = $('#lgre_elementor_login_align');
        var $elementorFormsAlign  = $('#lgre_elementor_forms_align');
        var $recaptchaTypeSelect  = $('#lgre_recaptcha_type');
        var $recaptchaV2Rows      = $('.lgre-recaptcha-v2-row');
        var $recaptchaV3Rows      = $('.lgre-recaptcha-v3-row');

        function isRecaptchaEnabled() {
            return $recaptchaCheckbox.length && $recaptchaCheckbox.is(':checked');
        }

        function getRecaptchaType() {
            if (!$recaptchaTypeSelect.length) {
                return 'v2_checkbox';
            }
            return String($recaptchaTypeSelect.val() || 'v2_checkbox');
        }

        function isRecaptchaV3Selected() {
            return getRecaptchaType() === 'v3_score';
        }

        function syncRecaptchaTypeSections() {
            var isV3 = isRecaptchaV3Selected();

            if ($recaptchaV2Rows.length) {
                $recaptchaV2Rows.toggle(!isV3);
            }

            if ($recaptchaV3Rows.length) {
                $recaptchaV3Rows.toggle(isV3);
            }
        }

        function syncLogoutRedirectField() {
            var isV3 = isRecaptchaV3Selected();

            if ($elementorLoginToggle.length) {
                var loginEnabled = $elementorLoginToggle.is(':checked');
                if ($logoutUrlField.length) {
                    $logoutUrlField.prop('disabled', !loginEnabled);
                }
                if ($elementorLoginAlign.length) {
                    $elementorLoginAlign.prop('disabled', !loginEnabled || isV3);
                }
            }

            if ($elementorFormsToggle.length && $elementorFormsAlign.length) {
                $elementorFormsAlign.prop('disabled', !$elementorFormsToggle.is(':checked') || isV3);
            }
        }

        function syncRecaptchaDependentFields() {
            var recaptchaOn = isRecaptchaEnabled();

            if ($elementorLoginToggle.length) {
                $elementorLoginToggle.prop('disabled', !recaptchaOn);
            }

            if ($elementorFormsToggle.length) {
                $elementorFormsToggle.prop('disabled', !recaptchaOn);
            }

            if ($recaptchaWhitelistField.length) {
                $recaptchaWhitelistField.prop('disabled', !recaptchaOn);
            }

            syncLogoutRedirectField();
        }

        syncRecaptchaTypeSections();
        syncRecaptchaDependentFields();

        if ($recaptchaTypeSelect.length) {
            $recaptchaTypeSelect.on('change', function () {
                syncRecaptchaTypeSections();
                syncRecaptchaDependentFields();
            });
        }

        if ($recaptchaCheckbox.length) {
            $recaptchaCheckbox.on('change', syncRecaptchaDependentFields);
        }

        if ($elementorLoginToggle.length) {
            $elementorLoginToggle.on('change', syncLogoutRedirectField);
        }

        if ($elementorFormsToggle.length) {
            $elementorFormsToggle.on('change', syncLogoutRedirectField);
        }

        var $newFormToggles = $('#lgre_wp_registration_recaptcha_enabled, #lgre_wp_comments_recaptcha_enabled, #lgre_wc_reviews_recaptcha_enabled, #lgre_wc_registration_recaptcha_enabled, #lgre_wc_login_recaptcha_enabled, #lgre_wc_password_reset_recaptcha_enabled');
        var $newFormAlignments = $('#lgre_wp_comments_align, #lgre_wc_registration_align, #lgre_wc_login_align, #lgre_wc_password_reset_align');

        function syncNewFormProtectionFields() {
            var recaptchaOn = $recaptchaCheckbox.length && $recaptchaCheckbox.is(':checked');
            var isV3 = $recaptchaTypeSelect.length && $recaptchaTypeSelect.val() === 'v3_score';

            $newFormToggles.each(function () {
                var $toggle = $(this);
                if ($toggle.data('lgre-unavailable')) {
                    return;
                }
                $toggle.prop('disabled', !recaptchaOn);
            });

            $newFormAlignments.each(function () {
                var $alignment = $(this);
                var toggleId = $alignment.attr('id').replace(/_align$/, '_recaptcha_enabled');
                var $toggle = $('#' + toggleId);
                $alignment.prop('disabled', !$toggle.length || $toggle.is(':disabled') || !$toggle.is(':checked') || isV3);
            });
        }

        syncNewFormProtectionFields();
        $newFormToggles.on('change', syncNewFormProtectionFields);
        $recaptchaCheckbox.on('change', syncNewFormProtectionFields);
        $recaptchaTypeSelect.on('change', syncNewFormProtectionFields);

        var $verifyBtn = $('#lgre-recaptcha-verify-button');

        var $statusEl = $('#lgre-recaptcha-verification-status');
        if (!$statusEl.length) {
            $statusEl = $('.lgre-recaptcha-verification-status');
        }

        var $siteKeyEl = $('#lgre_recaptcha_site_key');
        var $secretEl  = $('#lgre_recaptcha_secret_key');

        var $verifyV3Btn       = $('#lgre-recaptcha-v3-verify-button');
        var $statusV3El        = $('#lgre-recaptcha-v3-verification-status');
        var $siteKeyV3El       = $('#lgre_recaptcha_v3_site_key');
        var $secretV3El        = $('#lgre_recaptcha_v3_secret_key');
        var $scoreThresholdV3El = $('#lgre_recaptcha_v3_score_threshold');

        var widgetId = null;
        var recaptchaScriptLoaded = false;
        var recaptchaScriptLoading = false;
        var recaptchaV3ScriptLoaded = false;
        var recaptchaV3ScriptLoading = false;
        var recaptchaV3ScriptSiteKey = '';

        function setStatusVerified() {
            var label = getText(recaptchaVerify, 'verifiedLabel', 'Verified');
            if ($statusEl.length) {
                $statusEl
                    .removeClass('lgre-badge--danger lgre-badge--success')
                    .addClass('lgre-badge--success')
                    .text(label);
            }
        }

        function setStatusNotVerified() {
            var label = getText(recaptchaVerify, 'notVerifiedLabel', 'Not verified');
            if ($statusEl.length) {
                $statusEl
                    .removeClass('lgre-badge--danger lgre-badge--success')
                    .addClass('lgre-badge--danger')
                    .text(label);
            }
        }

        function setRecaptchaToggleOn() {
            if (!$recaptchaCheckbox.length) {
                return;
            }

            $recaptchaCheckbox.prop('disabled', false);
            $recaptchaCheckbox.prop('checked', true).trigger('change');
        }

        function setVerifyMessage(text, isError) {
            var $msg = $('#lgre-recaptcha-verify-message');
            if (!$msg.length) {
                return;
            }

            var hasText = !!(text && String(text).length);

            $msg.text(text || '');

            $msg.toggleClass('lgre-verify-message--error', !!isError && hasText);

            if (!hasText) {
                $msg.removeClass('lgre-verify-message--error');
            }
        }

        function openVerifyModal() {
            var title = getText(recaptchaVerify, 'title', 'Verify reCAPTCHA');
            tb_show(title, '#TB_inline?inlineId=lgre-recaptcha-verify-modal&width=360&height=240');
            window.setTimeout(function () {
                $('#TB_window').css({ overflow: 'hidden' });
            }, 0);
        }

        function closeVerifyModal() {
            tb_remove();
        }

        function ensureRecaptchaScript(cb) {
            if (typeof window.grecaptcha !== 'undefined' && window.grecaptcha && typeof window.grecaptcha.render === 'function') {
                recaptchaScriptLoaded = true;
                recaptchaScriptLoading = false;
                cb(true);
                return;
            }

            if (recaptchaScriptLoaded) {
                cb(true);
                return;
            }

            if (recaptchaScriptLoading) {
                var tries = 0;
                var timer = window.setInterval(function () {
                    tries++;
                    if (recaptchaScriptLoaded) {
                        window.clearInterval(timer);
                        cb(true);
                    } else if (tries > 50) {
                        window.clearInterval(timer);
                        cb(false);
                    }
                }, 100);
                return;
            }

            recaptchaScriptLoading = true;

            var script = document.getElementById('lgre-admin-recaptcha-api');
            var needsScript = !script;
            if (needsScript) {
                script = document.createElement('script');
                script.id = 'lgre-admin-recaptcha-api';
                script.async = true;
                script.defer = true;
                script.src = 'https://www.google.com/recaptcha/api.js?onload=lgreAdminRecaptchaOnLoad&render=explicit';
            }

            var finished = false;
            var timeout = window.setTimeout(function () {
                finish(false);
            }, 15000);
            var timer = window.setInterval(checkReady, 100);

            function checkReady() {
                if (window.grecaptcha && typeof window.grecaptcha.render === 'function') {
                    finish(true);
                }
            }

            function finish(ok) {
                if (finished) {
                    return;
                }

                finished = true;
                window.clearTimeout(timeout);
                window.clearInterval(timer);
                script.removeEventListener('error', onError);
                if (window.lgreAdminRecaptchaOnLoad === checkReady) {
                    delete window.lgreAdminRecaptchaOnLoad;
                }
                if (!ok && script.parentNode) {
                    script.parentNode.removeChild(script);
                }
                recaptchaScriptLoaded = ok;
                recaptchaScriptLoading = false;
                cb(ok);
            }

            function onError() {
                finish(false);
            }

            window.lgreAdminRecaptchaOnLoad = checkReady;
            script.addEventListener('error', onError);
            if (needsScript) {
                document.head.appendChild(script);
            }
        }

        function resetRecaptchaWidget() {
            try {
                if (typeof window.grecaptcha !== 'undefined' && window.grecaptcha) {
                    if (widgetId !== null && typeof window.grecaptcha.reset === 'function') {
                        window.grecaptcha.reset(widgetId);
                    }
                }
            } catch (e) {}

            var container = document.getElementById('lgre-recaptcha-verify-widget');
            if (container) {
                container.innerHTML = '';
            }

            widgetId = null;
        }

        function renderRecaptchaWidget(siteKey, secretKey) {
            var container = document.getElementById('lgre-recaptcha-verify-widget');
            if (!container) {
                return;
            }

            resetRecaptchaWidget();

            try {
                widgetId = window.grecaptcha.render(container, {
                    sitekey: siteKey,
                    callback: function (token) {
                        verifyTokenWithServer(token, siteKey, secretKey);
                    },
                    'error-callback': function () {
                        setVerifyMessage(getText(recaptchaVerify, 'genericError', 'Verification failed.'), true);
                        setStatusNotVerified();
                    },
                    'expired-callback': function () {
                        setVerifyMessage('', false);
                    }
                });
            } catch (e) {
                setVerifyMessage(getText(recaptchaVerify, 'genericError', 'Verification failed.'), true);
                setStatusNotVerified();
            }
        }

        function verifyTokenWithServer(token, siteKey, secretKey) {
            if (siteKey !== $.trim($siteKeyEl.val()) || secretKey !== $.trim($secretEl.val())) {
                setVerifyMessage(getText(recaptchaVerify, 'genericError', 'Verification failed.'), true);
                setStatusNotVerified();
                resetRecaptchaWidget();
                return;
            }

            if (!ajaxUrl || !nonce) {
                setVerifyMessage(getText(recaptchaVerify, 'ajaxConfigError', 'Verification is not available due to a configuration error.'), true);
                setStatusNotVerified();
                return;
            }

            setVerifyMessage(getText(recaptchaVerify, 'verifying', 'Verifying…'), false);

            $.ajax({
                url: ajaxUrl,
                type: 'POST',
                dataType: 'json',
                timeout: 15000,
                data: {
                    action: 'lgre_verify_recaptcha_admin',
                    nonce: nonce,
                    siteKey: siteKey,
                    secretKey: secretKey,
                    token: token
                }
            })
            .done(function (resp) {
                if (resp && resp.success) {
                    setVerifyMessage(
                        (resp.data && resp.data.message) ? String(resp.data.message) : getText(recaptchaVerify, 'success', 'Verification succeeded.'),
                        false
                    );

                    setStatusVerified();
                    clearStoredV3UiState();

                    setRecaptchaToggleOn();
                    syncRecaptchaDependentFields();

                    window.setTimeout(function () {
                        resetRecaptchaWidget();
                        setVerifyMessage('', false);
                        closeVerifyModal();
                    }, 700);

                    return;
                }

                var msg = (resp && resp.data && resp.data.message) ? String(resp.data.message) : getText(recaptchaVerify, 'genericError', 'Verification failed.');
                setVerifyMessage(msg, true);
                setStatusNotVerified();

                resetRecaptchaWidget();
            })
            .fail(function (xhr) {
                var msg = getText(recaptchaVerify, 'genericError', 'Verification failed.');
                if (xhr && xhr.responseJSON && xhr.responseJSON.data && xhr.responseJSON.data.message) {
                    msg = String(xhr.responseJSON.data.message);
                }
                setVerifyMessage(msg, true);
                setStatusNotVerified();

                resetRecaptchaWidget();
            });
        }

        function setV3StatusVerified() {
            var label = getText(recaptchaVerify, 'verifiedLabel', 'Verified');
            if ($statusV3El.length) {
                $statusV3El
                    .removeClass('lgre-badge--danger lgre-badge--success')
                    .addClass('lgre-badge--success')
                    .text(label);
            }
        }

        function setV3StatusNotVerified() {
            var label = getText(recaptchaVerify, 'notVerifiedLabel', 'Not verified');
            if ($statusV3El.length) {
                $statusV3El
                    .removeClass('lgre-badge--danger lgre-badge--success')
                    .addClass('lgre-badge--danger')
                    .text(label);
            }
        }

        function setV3VerifyMessage(text, isError) {
            var $msg = $('#lgre-recaptcha-v3-verify-message');
            if (!$msg.length) {
                return;
            }

            var hasText = !!(text && String(text).length);

            $msg.text(text || '');
            $msg.toggleClass('lgre-verify-message--error', !!isError && hasText);

            if (!hasText) {
                $msg.removeClass('lgre-verify-message--error');
            }
        }

        function clearStoredV2UiState() {
            if ($siteKeyEl.length) {
                $siteKeyEl.val('');
            }

            if ($secretEl.length) {
                $secretEl.val('');
            }

            setStatusNotVerified();
            setVerifyMessage('', false);
        }

        function clearStoredV3UiState() {
            if ($siteKeyV3El.length) {
                $siteKeyV3El.val('');
            }

            if ($secretV3El.length) {
                $secretV3El.val('');
            }

            setV3StatusNotVerified();
            setV3VerifyMessage('', false);
        }

        function normalizeScoreThreshold(value) {
            value = String(value || '').replace(',', '.');

            var score = parseFloat(value);
            if (isNaN(score)) {
                score = 0.5;
            }

            if (score < 0) {
                score = 0;
            } else if (score > 1) {
                score = 1;
            }

            return String(score);
        }

        function hasRecaptchaV3Api() {
            return typeof window.grecaptcha !== 'undefined' &&
                window.grecaptcha &&
                typeof window.grecaptcha.ready === 'function' &&
                typeof window.grecaptcha.execute === 'function';
        }

        function waitForRecaptchaV3Api(cb) {
            var tries = 0;
            var finished = false;

            function done(ok) {
                if (finished) {
                    return;
                }

                finished = true;
                cb(!!ok);
            }

            function check() {
                tries++;

                if (hasRecaptchaV3Api()) {
                    try {
                        window.grecaptcha.ready(function () {
                            done(hasRecaptchaV3Api());
                        });
                    } catch (e) {
                        done(false);
                    }
                    return;
                }

                if (tries > 60) {
                    done(false);
                    return;
                }

                window.setTimeout(check, 100);
            }

            check();
        }

        function ensureRecaptchaV3Script(siteKey, cb) {
            siteKey = String(siteKey || '');

            if (!siteKey) {
                cb(false);
                return;
            }

            if (recaptchaV3ScriptLoaded && recaptchaV3ScriptSiteKey === siteKey) {
                waitForRecaptchaV3Api(cb);
                return;
            }

            if (recaptchaV3ScriptSiteKey && recaptchaV3ScriptSiteKey !== siteKey) {
                cb(false);
                return;
            }

            if (recaptchaV3ScriptLoading) {
                waitForRecaptchaV3Api(function (ok) {
                    recaptchaV3ScriptLoaded = !!ok;
                    recaptchaV3ScriptLoading = false;
                    cb(ok);
                });
                return;
            }

            var existing = document.getElementById('lgre-admin-recaptcha-v3-api');
            if (existing) {
                recaptchaV3ScriptLoading = true;
                waitForRecaptchaV3Api(function (ok) {
                    recaptchaV3ScriptLoaded = !!ok;
                    recaptchaV3ScriptLoading = false;
                    cb(ok);
                });
                return;
            }

            recaptchaV3ScriptLoading = true;
            recaptchaV3ScriptSiteKey = siteKey;

            var script = document.createElement('script');
            script.id = 'lgre-admin-recaptcha-v3-api';
            script.async = true;
            script.defer = true;
            script.src = 'https://www.google.com/recaptcha/api.js?render=' + encodeURIComponent(siteKey);
            script.onload = function () {
                waitForRecaptchaV3Api(function (ok) {
                    recaptchaV3ScriptLoaded = !!ok;
                    recaptchaV3ScriptLoading = false;
                    cb(ok);
                });
            };
            script.onerror = function () {
                recaptchaV3ScriptLoading = false;
                cb(false);
            };

            document.head.appendChild(script);
        }

        function verifyV3TokenWithServer(token) {
            var siteKey = $.trim($siteKeyV3El.val());
            var secretKey = $.trim($secretV3El.val());
            var scoreThreshold = normalizeScoreThreshold($scoreThresholdV3El.val());

            if (!siteKey || !secretKey) {
                setV3VerifyMessage(getText(recaptchaVerify, 'missingKeys', 'Please enter both keys.'), true);
                setV3StatusNotVerified();
                $verifyV3Btn.prop('disabled', false);
                return;
            }

            if (!ajaxUrl || !nonce) {
                setV3VerifyMessage(getText(recaptchaVerify, 'ajaxConfigError', 'Verification is not available due to a configuration error.'), true);
                setV3StatusNotVerified();
                $verifyV3Btn.prop('disabled', false);
                return;
            }

            setV3VerifyMessage(getText(recaptchaVerify, 'verifying', 'Verifying…'), false);

            $.ajax({
                url: ajaxUrl,
                type: 'POST',
                dataType: 'json',
                timeout: 15000,
                data: {
                    action: 'lgre_verify_recaptcha_v3_admin',
                    nonce: nonce,
                    siteKey: siteKey,
                    secretKey: secretKey,
                    scoreThreshold: scoreThreshold,
                    token: token
                }
            })
            .done(function (resp) {
                if (resp && resp.success) {
                    setV3VerifyMessage(
                        (resp.data && resp.data.message) ? String(resp.data.message) : getText(recaptchaVerify, 'success', 'Verification succeeded.'),
                        false
                    );

                    setV3StatusVerified();
                    clearStoredV2UiState();

                    if ($recaptchaTypeSelect.length) {
                        $recaptchaTypeSelect.val('v3_score');
                    }

                    setRecaptchaToggleOn();
                    syncRecaptchaTypeSections();
                    syncRecaptchaDependentFields();

                    window.setTimeout(function () {
                        setRecaptchaToggleOn();
                        syncRecaptchaTypeSections();
                        syncRecaptchaDependentFields();
                    }, 100);

                    return;
                }

                var msg = (resp && resp.data && resp.data.message) ? String(resp.data.message) : getText(recaptchaVerify, 'genericError', 'Verification failed.');
                setV3VerifyMessage(msg, true);
                setV3StatusNotVerified();
            })
            .fail(function (xhr) {
                var msg = getText(recaptchaVerify, 'genericError', 'Verification failed.');
                if (xhr && xhr.responseJSON && xhr.responseJSON.data && xhr.responseJSON.data.message) {
                    msg = String(xhr.responseJSON.data.message);
                }
                setV3VerifyMessage(msg, true);
                setV3StatusNotVerified();
            })
            .always(function () {
                if ($verifyV3Btn.length) {
                    $verifyV3Btn.prop('disabled', false);
                }
            });
        }

        function handleVerifyV3Click(e) {
            e.preventDefault();

            var siteKey = $.trim($siteKeyV3El.val());
            var secretKey = $.trim($secretV3El.val());
            var tokenDone = false;
            var tokenTimeout = null;

            function clearTokenTimeout() {
                if (tokenTimeout) {
                    window.clearTimeout(tokenTimeout);
                    tokenTimeout = null;
                }
            }

            function failTokenGeneration(messageKey, fallback) {
                if (tokenDone) {
                    return;
                }

                tokenDone = true;
                clearTokenTimeout();
                setV3VerifyMessage(getText(recaptchaVerify, messageKey, fallback), true);
                setV3StatusNotVerified();
                $verifyV3Btn.prop('disabled', false);
            }

            function continueWithToken(token) {
                if (tokenDone) {
                    return;
                }

                if (typeof token !== 'string' || !token.trim()) {
                    failTokenGeneration('configurationError', 'Verification failed. Please check your keys, domain configuration, and try again.');
                    return;
                }

                tokenDone = true;
                clearTokenTimeout();
                verifyV3TokenWithServer(token);
            }

            if (!siteKey || !secretKey) {
                window.alert(getText(recaptchaVerify, 'missingKeys', 'Please enter both keys.'));
                setV3StatusNotVerified();
                return;
            }

            setV3VerifyMessage(getText(recaptchaVerify, 'verifying', 'Verifying…'), false);
            $verifyV3Btn.prop('disabled', true);

            tokenTimeout = window.setTimeout(function () {
                failTokenGeneration('configurationError', 'Verification failed. Please check your keys, domain configuration, and try again.');
            }, 12000);

            ensureRecaptchaV3Script(siteKey, function (ok) {
                if (tokenDone) {
                    return;
                }

                if (!ok || !hasRecaptchaV3Api()) {
                    failTokenGeneration('scriptBlocked', 'reCAPTCHA script could not be loaded.');
                    return;
                }

                try {
                    window.grecaptcha.ready(function () {
                        if (tokenDone) {
                            return;
                        }
                        try {
                            var tokenPromise = window.grecaptcha.execute(siteKey, { action: 'admin_verify' });

                            if (!tokenPromise || typeof tokenPromise.then !== 'function') {
                                failTokenGeneration('configurationError', 'Verification failed. Please check your keys, domain configuration, and try again.');
                                return;
                            }

                            tokenPromise.then(
                                function (token) {
                                    continueWithToken(token);
                                },
                                function () {
                                    failTokenGeneration('configurationError', 'Verification failed. Please check your keys, domain configuration, and try again.');
                                }
                            );
                        } catch (err) {
                            failTokenGeneration('configurationError', 'Verification failed. Please check your keys, domain configuration, and try again.');
                        }
                    });
                } catch (err) {
                    failTokenGeneration('configurationError', 'Verification failed. Please check your keys, domain configuration, and try again.');
                }
            });
        }

        function handleVerifyClick(e) {
            e.preventDefault();

            var siteKey = $.trim($siteKeyEl.val());
            var secretKey = $.trim($secretEl.val());

            if (!siteKey || !secretKey) {
                window.alert(getText(recaptchaVerify, 'missingKeys', 'Please enter both keys.'));
                setStatusNotVerified();
                return;
            }

            openVerifyModal();
            setVerifyMessage('', false);

            ensureRecaptchaScript(function (ok) {
                if (!ok) {
                    setVerifyMessage(getText(recaptchaVerify, 'scriptBlocked', 'reCAPTCHA script could not be loaded.'), true);
                    setStatusNotVerified();
                    return;
                }

                renderRecaptchaWidget(siteKey, secretKey);
            });
        }

        if ($verifyBtn.length) {
            $verifyBtn.on('click', handleVerifyClick);
        }

        if ($verifyV3Btn.length) {
            $verifyV3Btn.on('click', handleVerifyV3Click);
        }

        $(document).on('click', '#lgre-recaptcha-verify-close', function (e) {
            e.preventDefault();
            resetRecaptchaWidget();
            setVerifyMessage('', false);
            closeVerifyModal();
        });
    });
})(jQuery);
