/* global jQuery, lgreAdmin, tb_show, tb_remove */
(function ($) {
    'use strict';

    $(function () {
        if (window.lgreDebugMode && window.console && console.log) {
            console.log('Web-Art Login Shield admin.js loaded');
        }

        var $loginProtectRows   = $('.lgre-login-protect-row');
        var $loginProtectFields = $('.lgre-login-protect-field');

        var $recaptchaCheckbox    = $('#lgre_recaptcha_enabled');
        var $loginProtectCheckbox = $('#lgre_login_protect_enabled');

        // Advanced (single toggle + two fields).
        var $advancedSectionCheckbox = $('#lgre_advanced_section_enabled');
        var $advancedRows            = $('.lgre-advanced-row');

        var $advLoginSlugInput   = $('#lgre_adv_login_url_slug');
        var $advProtectSlugInput = $('#lgre_adv_protect_default_slug');

        // IP Blocklist (single toggle + textarea).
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

            // Built-in locale-based prefixes.
            var expected = (lang.indexOf('pl') === 0) ? 'bezpieczne-logowanie-' : 'secure-login-';

            // If backend provides a prefix, use it only if it matches the current locale direction.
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

            // Keep rows visible; just style/disable.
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
                // When turning ON, autogenerate only if empty.
                ensureAdvancedDefaultsIfEmpty();
                // No need for clones when enabled.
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
                // Fallback if field class isn't present.
                $ipBlocklistTextarea.prop('disabled', !enabled);
            }

            if (enabled) {
                removeIpBlocklistHiddenClones();
            }
        }

        function validateAdvancedBeforeSubmit(e) {
            // Always remove clones and rebuild them if needed (prevents duplicates).
            removeAdvancedHiddenClones();
            removeIpBlocklistHiddenClones();

            if (!isAdvancedEnabled()) {
                // Advanced OFF: fields are disabled; ensure values still get posted to avoid “losing settings”.
                ensureHiddenCloneForDisabledInput($advLoginSlugInput, 'lgre_adv_login_url_slug__hidden_clone');
                ensureHiddenCloneForDisabledInput($advProtectSlugInput, 'lgre_adv_protect_default_slug__hidden_clone');
            } else {
                // Advanced ON: enforce both required.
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
                // IP Blocklist OFF: textarea is disabled; ensure value still gets posted.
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

        // Login Protect.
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

        // Advanced.
        if ($advancedSectionCheckbox.length) {
            syncAdvancedSectionFields();
            $advancedSectionCheckbox.on('change', syncAdvancedSectionFields);
        }

        // IP Blocklist.
        if ($ipBlocklistCheckbox.length) {
            syncIpBlocklistFields();
            $ipBlocklistCheckbox.on('change', syncIpBlocklistFields);
        }

        if ($settingsForm.length) {
            $settingsForm.on('submit', validateAdvancedBeforeSubmit);
        }

        bindCopyLoginUrlButton();

        // reCAPTCHA-dependent fields.
        var $elementorLoginToggle = $('#lgre_elementor_login_recaptcha_enabled');
        var $elementorFormsToggle = $('#lgre_elementor_forms_recaptcha_enabled');
        var $logoutUrlField       = $('#lgre_logout_redirect_url');
        var $recaptchaWhitelistField = $('#lgre_recaptcha_whitelist');
        var $elementorLoginAlign  = $('#lgre_elementor_login_align');
        var $elementorFormsAlign  = $('#lgre_elementor_forms_align');

        function isRecaptchaEnabled() {
            return $recaptchaCheckbox.length && $recaptchaCheckbox.is(':checked');
        }

        function syncLogoutRedirectField() {
            if ($elementorLoginToggle.length) {
                var loginEnabled = $elementorLoginToggle.is(':checked');
                if ($logoutUrlField.length) {
                    $logoutUrlField.prop('disabled', !loginEnabled);
                }
                if ($elementorLoginAlign.length) {
                    $elementorLoginAlign.prop('disabled', !loginEnabled);
                }
            }

            if ($elementorFormsToggle.length && $elementorFormsAlign.length) {
                $elementorFormsAlign.prop('disabled', !$elementorFormsToggle.is(':checked'));
            }
        }

        function syncRecaptchaDependentFields() {
            var recaptchaOn = isRecaptchaEnabled();

            if ($elementorLoginToggle.length) {
                if (!recaptchaOn) {
                    $elementorLoginToggle.prop('checked', false);
                    $elementorLoginToggle.prop('disabled', true);
                } else {
                    $elementorLoginToggle.prop('disabled', false);
                }
            }

            if ($elementorFormsToggle.length) {
                if (!recaptchaOn) {
                    $elementorFormsToggle.prop('checked', false);
                    $elementorFormsToggle.prop('disabled', true);
                } else {
                    $elementorFormsToggle.prop('disabled', false);
                }
            }

            if ($recaptchaWhitelistField.length) {
                $recaptchaWhitelistField.prop('disabled', !recaptchaOn);
            }

            syncLogoutRedirectField();
        }

        syncRecaptchaDependentFields();

        if ($recaptchaCheckbox.length) {
            $recaptchaCheckbox.on('change', syncRecaptchaDependentFields);
        }

        if ($elementorLoginToggle.length) {
            $elementorLoginToggle.on('change', syncLogoutRedirectField);
        }

        if ($elementorFormsToggle.length) {
            $elementorFormsToggle.on('change', syncLogoutRedirectField);
        }

        // Verify modal.
        var $verifyBtn = $('#lgre-recaptcha-verify-button');

        var $statusEl = $('#lgre-recaptcha-verification-status');
        if (!$statusEl.length) {
            $statusEl = $('.lgre-recaptcha-verification-status');
        }

        var $siteKeyEl = $('#lgre_recaptcha_site_key');
        var $secretEl  = $('#lgre_recaptcha_secret_key');

        var widgetId = null;
        var recaptchaScriptLoaded = false;
        var recaptchaScriptLoading = false;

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

        /**
         * Sets the verify modal message.
         * Error styling is handled via CSS class (no inline colors).
         */
        function setVerifyMessage(text, isError) {
            var $msg = $('#lgre-recaptcha-verify-message');
            if (!$msg.length) {
                return;
            }

            var hasText = !!(text && String(text).length);

            $msg.text(text || '');

            // Apply/remove error class.
            $msg.toggleClass('lgre-verify-message--error', !!isError && hasText);

            // When clearing message, ensure class is removed.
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

            window.lgreAdminRecaptchaOnLoad = function () {
                recaptchaScriptLoaded = true;
                recaptchaScriptLoading = false;
                try { delete window.lgreAdminRecaptchaOnLoad; } catch (e) { window.lgreAdminRecaptchaOnLoad = undefined; }
                cb(true);
            };

            var existing = document.getElementById('lgre-admin-recaptcha-api');
            if (existing) {
                var triesExisting = 0;
                var timerExisting = window.setInterval(function () {
                    triesExisting++;
                    if (typeof window.grecaptcha !== 'undefined' && window.grecaptcha && typeof window.grecaptcha.render === 'function') {
                        recaptchaScriptLoaded = true;
                        recaptchaScriptLoading = false;
                        window.clearInterval(timerExisting);
                        cb(true);
                    } else if (triesExisting > 50) {
                        recaptchaScriptLoading = false;
                        window.clearInterval(timerExisting);
                        cb(false);
                    }
                }, 100);
                return;
            }

            var script = document.createElement('script');
            script.id = 'lgre-admin-recaptcha-api';
            script.async = true;
            script.defer = true;
            script.src = 'https://www.google.com/recaptcha/api.js?onload=lgreAdminRecaptchaOnLoad&render=explicit';
            script.onerror = function () {
                recaptchaScriptLoading = false;
                cb(false);
            };

            document.head.appendChild(script);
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

        function renderRecaptchaWidget(siteKey) {
            var container = document.getElementById('lgre-recaptcha-verify-widget');
            if (!container) {
                return;
            }

            resetRecaptchaWidget();

            try {
                // eslint-disable-next-line no-undef
                widgetId = grecaptcha.render(container, {
                    sitekey: siteKey,
                    callback: function (token) {
                        verifyTokenWithServer(token);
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

        function verifyTokenWithServer(token) {
            var siteKey = $.trim($siteKeyEl.val());
            var secretKey = $.trim($secretEl.val());

            if (!siteKey || !secretKey) {
                setVerifyMessage(getText(recaptchaVerify, 'missingKeys', 'Please enter both keys.'), true);
                setStatusNotVerified();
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

                    if ($recaptchaCheckbox.length) {
                        $recaptchaCheckbox.prop('disabled', false);
                        $recaptchaCheckbox.prop('checked', true).trigger('change');
                    }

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

                renderRecaptchaWidget(siteKey);
            });
        }

        if ($verifyBtn.length) {
            $verifyBtn.on('click', handleVerifyClick);
        }

        $(document).on('click', '#lgre-recaptcha-verify-close', function (e) {
            e.preventDefault();
            resetRecaptchaWidget();
            setVerifyMessage('', false);
            closeVerifyModal();
        });
    });
})(jQuery);
