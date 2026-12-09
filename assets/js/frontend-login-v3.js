(function (init) {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})(function () {
    'use strict';

    if (typeof window.LGRElementorRecaptchaV3 === 'undefined') {
        return;
    }

    var config              = window.LGRElementorRecaptchaV3 || {};
    var siteKey             = (typeof config.siteKey === 'string') ? config.siteKey : '';
    var action              = (typeof config.action === 'string') ? config.action : 'wp_login';
    var logoutRedirect      = (typeof config.logoutRedirect === 'string') ? config.logoutRedirect : '';
    var isWhitelisted       = false;
    var ipPolicy            = siteKey ? (window.LGRERecaptchaIPPolicy || null) : null;
    var errorMessage        = (typeof config.errorMessage === 'string' && config.errorMessage !== '') ? config.errorMessage : 'reCAPTCHA verification could not be completed. Please try again.';
    var ajaxUrl             = config.ajaxUrl || '';
    var ajaxAction          = config.ajaxAction || 'lgre_elementor_login';
    var lockoutStatusAction = config.lockoutStatusAction || 'lgre_elementor_login_lockout_status';
    var nonce               = '';
    var loginSessionRequest = null;
    var loginErrorMessage   = config.loginErrorMessage || 'Login request could not be completed. Please try again.';
    var networkErrorMessage = config.networkErrorMessage || 'Could not contact the login server. Please try again.';
    var lockoutLabel        = config.lockoutLabel || 'Try again in:';
    var lockoutMessage      = config.lockoutMessage || 'Too many failed login attempts. Please try again later.';
    var loginProtectEnabled = config.loginProtectEnabled === '1';

    function forEachNodeList(nodeList, callback) {
        if (!nodeList || !nodeList.length) {
            return;
        }

        if (typeof nodeList.forEach === 'function') {
            nodeList.forEach(callback);
            return;
        }

        for (var i = 0; i < nodeList.length; i++) {
            callback(nodeList[i], i);
        }
    }

    function hasGrecaptchaExecute() {
        return (
            typeof window.grecaptcha !== 'undefined' &&
            window.grecaptcha &&
            typeof window.grecaptcha.ready === 'function' &&
            typeof window.grecaptcha.execute === 'function'
        );
    }

    function hasNativeElementorRecaptcha(form) {
        if (!form || typeof form.querySelector !== 'function') {
            return false;
        }

        return !!form.querySelector(
            '.elementor-field-type-recaptcha, ' +
            '.elementor-field-type-recaptcha_v3, ' +
            '.g-recaptcha, ' +
            'textarea[name="g-recaptcha-response"], ' +
            'input[name="g-recaptcha-response"]:not([data-lgre-recaptcha-field="1"])'
        );
    }

    function isElementorLoginForm(form) {
        if (!form || typeof form.querySelector !== 'function') {
            return false;
        }

        if (form.querySelector('[data-lgre-native-login="1"]')) {
            return false;
        }

        if (!form.querySelector('input[name="log"]') || !form.querySelector('input[name="pwd"]')) {
            return false;
        }

        if (form.closest && form.closest('.elementor-widget-login')) {
            return true;
        }

        if (form.classList && form.classList.contains('elementor-login')) {
            return true;
        }

        return false;
    }

    function collectLoginForms() {
        var forms = [];
        var seen = [];

        function addForm(form) {
            if (!isElementorLoginForm(form) || seen.indexOf(form) !== -1) {
                return;
            }

            seen.push(form);
            forms.push(form);
        }

        forEachNodeList(document.querySelectorAll('.elementor-widget-login form'), addForm);
        forEachNodeList(document.querySelectorAll('form.elementor-login'), addForm);

        return forms;
    }

    function cleanupRecaptchaFields(form) {
        if (!form || typeof form.querySelectorAll !== 'function') {
            return;
        }

        var fields = form.querySelectorAll(
            'input[name="lgre_recaptcha_status"], ' +
            'input[name="lgre_recaptcha_expected"], ' +
            'input[name="g-recaptcha-response"][data-lgre-recaptcha-field="1"]'
        );

        forEachNodeList(fields, function (field) {
            if (field && field.parentNode) {
                field.parentNode.removeChild(field);
            }
        });

        form.removeAttribute('data-lgre-v3-submitting');
        form.removeAttribute('data-lgre-v3-pending');
        clearRecaptchaMessage(form);
    }

    function waitForGrecaptcha(callback, attempt) {
        var currentAttempt = attempt || 0;

        if (hasGrecaptchaExecute()) {
            callback(true);
            return;
        }

        if (currentAttempt >= 40) {
            callback(false);
            return;
        }

        window.setTimeout(function () {
            waitForGrecaptcha(callback, currentAttempt + 1);
        }, 50);
    }

    function loadRecaptchaApi(callback, skipExistingScripts) {
        if (isWhitelisted || !siteKey) {
            callback(true);
            return;
        }

        var script = document.getElementById('lgre-google-recaptcha-v3-dynamic');

        if (!script && !skipExistingScripts) {
            var existingScripts = document.querySelectorAll('script[src*="/recaptcha/api.js"]');
            for (var i = 0; i < existingScripts.length; i++) {
                var apiUrl;
                try {
                    apiUrl = new URL(existingScripts[i].src, document.baseURI);
                } catch (e) {
                    continue;
                }

                if (apiUrl.protocol !== 'https:' ||
                    (apiUrl.hostname !== 'www.google.com' && apiUrl.hostname !== 'www.recaptcha.net') ||
                    apiUrl.pathname !== '/recaptcha/api.js' ||
                    apiUrl.searchParams.get('render') !== siteKey) {
                    continue;
                }

                if (existingScripts[i].getAttribute('data-lgre-api-error') === '1') {
                    loadRecaptchaApi(callback, true);
                    return;
                }

                var completed = false;
                var complete = function (ready) {
                    if (!completed) {
                        completed = true;
                        callback(ready);
                    }
                };
                var retry = function () {
                    if (completed) {
                        return;
                    }
                    if (hasGrecaptchaExecute()) {
                        complete(true);
                        return;
                    }
                    loadRecaptchaApi(complete, true);
                };

                existingScripts[i].addEventListener('load', function () {
                    waitForGrecaptcha(complete, 0);
                }, { once: true });
                existingScripts[i].addEventListener('error', retry, { once: true });
                waitForGrecaptcha(function (ready) {
                    if (ready) {
                        complete(true);
                    }
                }, 0);
                return;
            }
        }

        function handleLoad() {
            script.setAttribute('data-lgre-loaded', '1');
            waitForGrecaptcha(callback, 0);
        }

        function handleError() {
            script.setAttribute('data-lgre-error', '1');
            callback(false);
        }

        if (script) {
            if (script.getAttribute('data-lgre-loaded') === '1') {
                waitForGrecaptcha(callback, 0);
                return;
            }

            if (script.getAttribute('data-lgre-error') === '1') {
                if (script.parentNode) {
                    script.parentNode.removeChild(script);
                }
                script = null;
            } else {
                script.addEventListener('load', handleLoad, { once: true });
                script.addEventListener('error', handleError, { once: true });
                return;
            }
        }

        script = document.createElement('script');
        script.id = 'lgre-google-recaptcha-v3-dynamic';
        script.src = 'https://www.google.com/recaptcha/api.js?render=' + encodeURIComponent(siteKey);
        script.async = true;
        script.defer = true;
        script.setAttribute('data-lgre-loaded', '0');
        script.addEventListener('load', handleLoad, { once: true });
        script.addEventListener('error', handleError, { once: true });

        var firstScript = document.getElementsByTagName('script')[0];
        if (firstScript && firstScript.parentNode) {
            firstScript.parentNode.insertBefore(script, firstScript);
        } else if (document.head) {
            document.head.appendChild(script);
        } else {
            document.documentElement.appendChild(script);
        }
    }

    function submitForm(form, submitButton) {
        form.setAttribute('data-lgre-v3-submitting', '1');

        if (typeof form.requestSubmit === 'function') {
            if (submitButton) {
                form.requestSubmit(submitButton);
            } else {
                form.requestSubmit();
            }
            return;
        }

        if (typeof form.submit === 'function') {
            form.submit();
        }
    }

    function getSubmitButton(form) {
        return form ? (form.querySelector('button[type="submit"]') || form.querySelector('input[type="submit"]')) : null;
    }

    function getRecaptchaMessage(form, submitButton) {
        if (!form) {
            return null;
        }

        var message = form.querySelector('.lgre-recaptcha-message');
        if (message) {
            return message;
        }

        message = document.createElement('div');
        message.className = 'lgre-recaptcha-message';
        message.setAttribute('role', 'alert');
        message.setAttribute('aria-live', 'polite');
        message.hidden = true;

        if (submitButton && submitButton.parentNode) {
            submitButton.parentNode.insertBefore(message, submitButton);
            return message;
        }

        form.appendChild(message);
        return message;
    }

    function showRecaptchaMessage(form, submitButton, text) {
        var message = getRecaptchaMessage(form, submitButton);
        if (!message) {
            return;
        }

        message.textContent = text || errorMessage;
        message.hidden = false;
    }

    function clearRecaptchaMessage(form) {
        var message = form ? form.querySelector('.lgre-recaptcha-message') : null;
        if (!message) {
            return;
        }

        message.textContent = '';
        message.hidden = true;
    }

    function collectAuthMessages(form) {
        var messages = [];
        var node;

        if (!form) {
            return messages;
        }

        if (typeof form.querySelectorAll === 'function') {
            forEachNodeList(form.querySelectorAll('.lgre-login-auth-message'), function (message) {
                messages.push(message);
            });
        }

        if (form.previousElementSibling) {
            node = form.previousElementSibling;
            while (node && node.classList && node.classList.contains('lgre-login-auth-message')) {
                messages.push(node);
                node = node.previousElementSibling;
            }
        }

        return messages;
    }

    function getAuthMessage(form) {
        var messages;
        var message;
        var index;

        if (!form) {
            return null;
        }

        messages = collectAuthMessages(form);
        if (messages.length) {
            message = messages[0];
            message.setAttribute('data-lgre-login-auth-message', '1');

            for (index = 1; index < messages.length; index++) {
                if (messages[index] && messages[index].parentNode) {
                    messages[index].parentNode.removeChild(messages[index]);
                }
            }

            return message;
        }

        message = document.createElement('div');
        message.className = 'lgre-login-auth-message';
        message.setAttribute('data-lgre-login-auth-message', '1');
        message.setAttribute('role', 'alert');
        message.setAttribute('aria-live', 'assertive');
        message.hidden = true;

        if (form.parentNode) {
            form.parentNode.insertBefore(message, form);
        } else {
            form.insertBefore(message, form.firstChild);
        }

        return message;
    }

    function showAuthMessage(form, html) {
        var message = getAuthMessage(form);
        if (!message) {
            return;
        }

        message.innerHTML = html || '<div>' + loginErrorMessage + '</div>';
        message.hidden = false;
    }

    function clearAuthMessage(form) {
        var messages = collectAuthMessages(form);
        var index;

        if (!messages.length) {
            return;
        }

        messages[0].innerHTML = '';
        messages[0].hidden = true;

        for (index = 1; index < messages.length; index++) {
            if (messages[index] && messages[index].parentNode) {
                messages[index].parentNode.removeChild(messages[index]);
            }
        }
    }

    function formatMMSS(totalSeconds) {
        var secondsTotal = parseInt(totalSeconds, 10) || 0;
        if (secondsTotal < 0) {
            secondsTotal = 0;
        }

        var minutes = Math.floor(secondsTotal / 60);
        var seconds = secondsTotal % 60;
        var mm = (minutes < 10) ? ('0' + minutes) : String(minutes);
        var ss = (seconds < 10) ? ('0' + seconds) : String(seconds);

        return mm + ':' + ss;
    }

    function parseCountdownText(text) {
        var value = String(text || '').match(/(\d+)\s*:\s*([0-5]?\d)/);
        if (!value) {
            return 0;
        }

        return ((parseInt(value[1], 10) || 0) * 60) + (parseInt(value[2], 10) || 0);
    }

    function normalizeLockout(lockout) {
        if (!lockout) {
            return null;
        }

        var lockoutUntil = parseInt(lockout.lockoutUntil || lockout.lockout_until || 0, 10) || 0;
        var serverNow = parseInt(lockout.serverNow || lockout.server_now || 0, 10) || 0;
        var remaining = parseInt(lockout.remainingSeconds || lockout.remaining_seconds || 0, 10) || 0;
        var deadlineMs = parseInt(lockout.deadlineMs || lockout.deadline_ms || 0, 10) || 0;
        var clientNow = Math.floor(Date.now() / 1000);

        if (deadlineMs && deadlineMs > Date.now()) {
            remaining = Math.ceil((deadlineMs - Date.now()) / 1000);
        }

        if (!serverNow) {
            serverNow = clientNow;
        }

        if (!remaining && lockoutUntil && serverNow && lockoutUntil > serverNow) {
            remaining = lockoutUntil - serverNow;
        }

        if (!remaining && lockoutUntil && lockoutUntil > clientNow) {
            remaining = lockoutUntil - clientNow;
        }

        if (remaining <= 0) {
            return null;
        }

        if (!lockoutUntil || lockoutUntil <= serverNow) {
            lockoutUntil = serverNow + remaining;
        }

        if (!deadlineMs || deadlineMs <= Date.now()) {
            deadlineMs = Date.now() + (remaining * 1000);
        }

        return {
            lockoutUntil: lockoutUntil,
            serverNow: serverNow,
            remainingSeconds: remaining,
            deadlineMs: deadlineMs
        };
    }

    function getLockoutFromMessage(form) {
        var message = form ? form.querySelector('.lgre-login-auth-message') : null;
        var countdown = message ? message.querySelector('.lgre-login-lockout-countdown') : null;

        if (!countdown) {
            return null;
        }

        return normalizeLockout({
            lockoutUntil: countdown.getAttribute('data-lockout-until'),
            serverNow: countdown.getAttribute('data-server-now'),
            remainingSeconds: countdown.getAttribute('data-remaining-seconds') || parseCountdownText(countdown.textContent)
        });
    }

    function canUseLockoutStatusAjax() {
        return !!(ajaxUrl && nonce && lockoutStatusAction && typeof window.fetch === 'function' && typeof window.FormData === 'function');
    }

    function clearLockoutState(form, submitButton) {
        if (!form) {
            return;
        }

        form.removeAttribute('data-lgre-login-locked');
        form.lgreLockoutDeadlineMs = 0;
        form.lgreLockoutLastStatusCheckMs = 0;

        if (submitButton) {
            submitButton.disabled = false;
        }


        if (form.lgreLockoutTimer) {
            window.clearInterval(form.lgreLockoutTimer);
            form.lgreLockoutTimer = null;
        }

        clearAuthMessage(form);
    }

    function checkLockoutStatus(form, submitButton, countdown) {
        if (!form || !canUseLockoutStatusAjax()) {
            return;
        }

        if (form.lgreLockoutStatusPending) {
            return;
        }

        form.lgreLockoutStatusPending = true;

        var settled = false;
        var controller = window.AbortController ? new window.AbortController() : null;
        var deadline = form.lgreLockoutDeadlineMs;
        var timer = window.setTimeout(function () {
            finish();
            if (controller) {
                controller.abort();
            }
        }, 10000);

        function finish() {
            if (!settled) {
                settled = true;
                window.clearTimeout(timer);
                form.lgreLockoutStatusPending = false;
            }
        }

        var formData = new FormData();
        setFormDataValue(formData, 'action', lockoutStatusAction);
        setFormDataValue(formData, 'nonce', nonce);
        setFormDataValue(formData, '_', String(Date.now()));

        Promise.resolve().then(function () {
            if (settled) {
                return null;
            }
            return window.fetch(ajaxUrl, {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: {
                    'Cache-Control': 'no-store'
                },
                signal: controller ? controller.signal : undefined,
                body: formData
            });
        }).then(function (response) {
            return !settled && response ? response.json() : null;
        }).then(function (payload) {
            if (settled || form.lgreLockoutDeadlineMs !== deadline) {
                return;
            }
            var data = payload && payload.data ? payload.data : {};
            var freshLockout = data.lockout ? normalizeLockout(data.lockout) : null;

            if (payload && payload.success && data.locked === false) {
                clearLockoutState(form, submitButton);
                return;
            }

            if (!freshLockout) {
                return;
            }

            if (!countdown && form.querySelector) {
                countdown = form.querySelector('.lgre-login-lockout-countdown');
            }

            if (!countdown) {
                return;
            }

            countdown.setAttribute('data-lockout-until', String(freshLockout.lockoutUntil));
            countdown.setAttribute('data-server-now', String(freshLockout.serverNow));
            countdown.setAttribute('data-remaining-seconds', String(freshLockout.remainingSeconds));
            form.lgreLockoutDeadlineMs = freshLockout.deadlineMs;
        }).catch(function () {
        }).then(finish);
    }

    function startLockoutCountdown(form, submitButton, lockout) {
        lockout = normalizeLockout(lockout) || getLockoutFromMessage(form);

        if (!form || !lockout) {
            return false;
        }

        var lockoutUntil = lockout.lockoutUntil;
        var serverNow = lockout.serverNow;
        var deadlineMs = lockout.deadlineMs;

        form.lgreLockoutDeadlineMs = deadlineMs;
        form.lgreLockoutLastStatusCheckMs = 0;


        form.setAttribute('data-lgre-login-locked', '1');

        if (submitButton) {
            submitButton.disabled = true;
        }

        var message = getAuthMessage(form);
        if (!message) {
            return false;
        }

        message.hidden = false;

        var countdown = message.querySelector('.lgre-login-lockout-countdown');
        if (!countdown) {
            var wrapper = document.createElement('div');
            wrapper.className = 'lgre-login-lockout-line';
            wrapper.appendChild(document.createTextNode(lockoutLabel + ' '));

            var strong = document.createElement('strong');
            countdown = document.createElement('span');
            countdown.className = 'lgre-login-lockout-countdown';
            strong.appendChild(countdown);
            wrapper.appendChild(strong);
            message.appendChild(wrapper);
        }

        countdown.setAttribute('data-lockout-until', String(lockoutUntil));
        countdown.setAttribute('data-server-now', String(serverNow));
        countdown.setAttribute('data-remaining-seconds', String(lockout.remainingSeconds || Math.ceil((deadlineMs - Date.now()) / 1000)));
        var timer = form.lgreLockoutTimer || null;

        if (timer) {
            window.clearInterval(timer);
        }

        function remainingSeconds() {
            return Math.max(0, Math.ceil(((form.lgreLockoutDeadlineMs || deadlineMs) - Date.now()) / 1000));
        }

        function update() {
            var remaining = remainingSeconds();
            countdown.textContent = formatMMSS(remaining);

            if (remaining > 0 && canUseLockoutStatusAjax()) {
                var nowMs = Date.now();
                if (!form.lgreLockoutLastStatusCheckMs || (nowMs - form.lgreLockoutLastStatusCheckMs) >= 5000) {
                    form.lgreLockoutLastStatusCheckMs = nowMs;
                    checkLockoutStatus(form, submitButton, countdown);
                }
            }

            if (remaining <= 0) {
                clearLockoutState(form, submitButton);
            }
        }

        update();
        form.lgreLockoutTimer = window.setInterval(update, 1000);

        return true;
    }

    function initializeLockoutFromServer(form) {
        if (!form || !loginProtectEnabled || !ajaxUrl || typeof window.fetch !== 'function' || typeof window.FormData !== 'function' || form.getAttribute('data-lgre-lockout-initialized') === '1') {
            return;
        }

        form.setAttribute('data-lgre-lockout-initialized', '1');
        refreshLoginSession().then(function (session) {
            if (session.authenticated === true) {
                return;
            }

            nonce = session.nonce;
            if (form.getAttribute('data-lgre-login-attempted') === '1' || form.getAttribute('data-lgre-login-locked') === '1') {
                return;
            }

            var lockout = normalizeLockout(session.lockout);
            if (!lockout) {
                return;
            }

            showAuthMessage(form, session.lockoutHtml || '<div>' + lockoutMessage + '</div>');
            startLockoutCountdown(form, getSubmitButton(form), lockout);
        }).catch(function () {
            // Authentication remains enforced by the server if the status check fails.
        });
    }

    function setFormDataValue(formData, key, value) {
        if (typeof formData.set === 'function') {
            formData.set(key, value);
            return;
        }

        formData.append(key, value);
    }

    function canUseAjax() {
        return !!(ajaxUrl && typeof window.fetch === 'function' && typeof window.FormData === 'function');
    }

    function clearLoginToken(form) {
        var token = form.querySelector('input[name="g-recaptcha-response"]');
        var status = form.querySelector('input[name="lgre_recaptcha_status"]');
        if (token) { token.value = ''; }
        if (status) { status.value = ''; }
    }

    function refreshLoginSession() {
        if (loginSessionRequest) {
            return loginSessionRequest;
        }

        loginSessionRequest = new Promise(function (resolve, reject) {
            var controller = typeof window.AbortController === 'function' ? new window.AbortController() : null;
            var timer = window.setTimeout(function () {
                reject(new Error('Session request timed out'));
                if (controller) {
                    controller.abort();
                }
            }, 10000);
            var sessionData = new FormData();
            setFormDataValue(sessionData, 'action', 'lgre_elementor_login_session');

            window.fetch(ajaxUrl, {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                body: sessionData,
                signal: controller ? controller.signal : undefined
            }).then(function (response) {
                if (!response.ok) {
                    throw new Error('Session request failed');
                }
                return response.json();
            }).then(function (payload) {
                var data = payload && payload.data;
                if (!payload || !payload.success || !data || (data.authenticated !== true && (typeof data.nonce !== 'string' || !data.nonce))) {
                    throw new Error('Invalid session response');
                }
                resolve(data);
            }).catch(reject).then(function () {
                window.clearTimeout(timer);
            });
        }).then(function (session) {
            loginSessionRequest = null;
            return session;
        }, function (error) {
            loginSessionRequest = null;
            throw error;
        });
        return loginSessionRequest;
    }

    function submitLoginAjax(form, submitButton) {
        if (!canUseAjax()) {
            return false;
        }

        if (form.getAttribute('data-lgre-login-pending') === '1') {
            return true;
        }

        form.setAttribute('data-lgre-login-pending', '1');

        if (submitButton) {
            submitButton.disabled = true;
        }

        refreshLoginSession().then(function (session) {
            if (session.authenticated === true) {
                window.location.reload();
                return null;
            }

            nonce = session.nonce;
            var formData = new FormData(form);
            setFormDataValue(formData, 'action', ajaxAction);
            setFormDataValue(formData, 'nonce', nonce);

            return new Promise(function (resolve, reject) {
                var controller = typeof window.AbortController === 'function' ? new window.AbortController() : null;
                var timer = window.setTimeout(function () {
                    reject(new Error('Login request timed out'));
                    if (controller) {
                        controller.abort();
                    }
                }, 15000);

                window.fetch(ajaxUrl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    body: formData,
                    signal: controller ? controller.signal : undefined
                }).then(function (response) {
                    return response.json();
                }).then(resolve, reject).then(function () {
                    window.clearTimeout(timer);
                });
            });
        }).then(function (payload) {
            if (payload === null) {
                return;
            }
            var data = payload && payload.data ? payload.data : {};

            if (payload && payload.success) {
                if (data.redirect) {
                    window.location.href = data.redirect;
                    return;
                }

                window.location.reload();
                return;
            }

            showAuthMessage(form, data.html || '<div>' + loginErrorMessage + '</div>');
            clearLoginToken(form);

            if (startLockoutCountdown(form, submitButton, data.lockout || null)) {
                return;
            }

            if (submitButton) {
                submitButton.disabled = false;
            }
        }).catch(function () {
            showAuthMessage(form, '<div>' + networkErrorMessage + '</div>');
            clearLoginToken(form);

            if (submitButton) {
                submitButton.disabled = false;
            }
        }).then(function () {
            form.removeAttribute('data-lgre-login-pending');
        });

        return true;
    }

    function setupLoginForm(form) {
        if (!form) {
            return;
        }

        if (hasNativeElementorRecaptcha(form)) {
            cleanupRecaptchaFields(form);
            form.setAttribute('data-lgre-v3-ready', '1');
            return;
        }

        if (form.getAttribute('data-lgre-v3-ready') === '1') {
            return;
        }

        var hasUserField = !!form.querySelector('input[name="log"]');
        var hasPassField = !!form.querySelector('input[name="pwd"]');

        if (!hasUserField || !hasPassField) {
            return;
        }

        if (hasNativeElementorRecaptcha(form)) {
            cleanupRecaptchaFields(form);
            form.setAttribute('data-lgre-v3-ready', '1');
            return;
        }

        form.setAttribute('data-lgre-v3-ready', '1');
        initializeLockoutFromServer(form);

        var tokenInput = form.querySelector('input[name="g-recaptcha-response"]');
        if (!tokenInput) {
            tokenInput = document.createElement('input');
            tokenInput.type = 'hidden';
            tokenInput.name = 'g-recaptcha-response';
            tokenInput.value = '';
            tokenInput.setAttribute('data-lgre-recaptcha-field', '1');
            form.appendChild(tokenInput);
        }

        var statusInput = form.querySelector('input[name="lgre_recaptcha_status"]');
        if (!statusInput) {
            statusInput = document.createElement('input');
            statusInput.type = 'hidden';
            statusInput.name = 'lgre_recaptcha_status';
            statusInput.value = '';
            statusInput.setAttribute('data-lgre-recaptcha-field', '1');
            form.appendChild(statusInput);
        }

        var expectedInput = form.querySelector('input[name="lgre_recaptcha_expected"]');
        if (!expectedInput) {
            expectedInput = document.createElement('input');
            expectedInput.type = 'hidden';
            expectedInput.name = 'lgre_recaptcha_expected';
            expectedInput.value = '1';
            expectedInput.setAttribute('data-lgre-recaptcha-field', '1');
            form.appendChild(expectedInput);
        }

        if (!isWhitelisted && siteKey) {
            loadRecaptchaApi(function () {});
        }

        function setStatus(value) {
            if (statusInput) {
                statusInput.value = value;
            }
        }

        function setToken(value) {
            if (tokenInput) {
                tokenInput.value = value;
            }
        }

        form.addEventListener(
            'submit',
            function (event) {
                if (hasNativeElementorRecaptcha(form)) {
                    cleanupRecaptchaFields(form);
                    return;
                }

                if (form.getAttribute('data-lgre-v3-submitting') === '1') {
                    form.removeAttribute('data-lgre-v3-submitting');
                    return;
                }

                var submitButton = getSubmitButton(form);

                if (form.getAttribute('data-lgre-login-locked') === '1') {
                    event.preventDefault();
                    event.stopPropagation();
                    return;
                }

                if (form.getAttribute('data-lgre-login-pending') === '1' || form.getAttribute('data-lgre-v3-pending') === '1') {
                    event.preventDefault();
                    event.stopPropagation();
                    return;
                }

                event.preventDefault();
                event.stopPropagation();
                form.setAttribute('data-lgre-login-attempted', '1');

                var useAjax = canUseAjax();

                form.setAttribute('data-lgre-v3-pending', '1');
                setToken('');
                setStatus('');
                clearRecaptchaMessage(form);
                clearAuthMessage(form);

                function failRecaptcha() {
                    form.removeAttribute('data-lgre-v3-pending');
                    setStatus('widget_error');
                    setToken('');
                    showRecaptchaMessage(form, submitButton, errorMessage);
                }

                function passRecaptcha(token) {
                    form.removeAttribute('data-lgre-v3-pending');
                    setToken(token);
                    setStatus('ok');
                    clearRecaptchaMessage(form);

                    if (useAjax) {
                        submitLoginAjax(form, submitButton);
                    } else {
                        submitForm(form, submitButton);
                    }
                }

                if (isWhitelisted || !siteKey) {
                    form.removeAttribute('data-lgre-v3-pending');

                    if (useAjax) {
                        submitLoginAjax(form, submitButton);
                    } else {
                        submitForm(form, submitButton);
                    }
                    return;
                }

                var completed = false;
                var timeoutId = window.setTimeout(function () {
                    if (completed) {
                        return;
                    }

                    completed = true;
                    failRecaptcha();
                }, 10000);

                function complete(token) {
                    if (completed) {
                        return;
                    }

                    completed = true;
                    window.clearTimeout(timeoutId);

                    if (typeof token !== 'string' || token.trim() === '') {
                        failRecaptcha();
                        return;
                    }

                    passRecaptcha(token);
                }

                loadRecaptchaApi(function (ready) {
                    if (completed) {
                        return;
                    }
                    if (!ready || !hasGrecaptchaExecute()) {
                        complete('');
                        return;
                    }
                    try {
                        window.grecaptcha.ready(function () {
                            if (completed) {
                                return;
                            }
                            var recaptchaPromise;

                            try {
                                recaptchaPromise = window.grecaptcha.execute(siteKey, { action: action });
                            } catch (e) {
                                complete('');
                                return;
                            }

                            if (!recaptchaPromise || typeof recaptchaPromise.then !== 'function') {
                                complete('');
                                return;
                            }

                            recaptchaPromise.then(function (token) {
                                complete(token);
                            }, function () {
                                complete('');
                            });
                        });
                    } catch (e) {
                        complete('');
                    }
                });
            },
            true
        );
    }

    function cleanupNativeRecaptchaWidgets(root) {
        if (!root || root.nodeType !== 1) {
            return;
        }

        var nodes = [];
        var selector = '.elementor-field-type-recaptcha, .elementor-field-type-recaptcha_v3, .g-recaptcha, textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"]:not([data-lgre-recaptcha-field="1"])';

        if (root.matches && root.matches(selector)) {
            nodes.push(root);
        }

        if (root.querySelectorAll) {
            forEachNodeList(root.querySelectorAll(selector), function (node) {
                nodes.push(node);
            });
        }

        forEachNodeList(nodes, function (node) {
            var form = node && node.closest ? node.closest('.elementor-widget-login form') : null;
            if (form && hasNativeElementorRecaptcha(form)) {
                cleanupRecaptchaFields(form);
                form.setAttribute('data-lgre-v3-ready', '1');
            }
        });
    }

    function syncVisibleLockouts() {
        var lockedForms = document.querySelectorAll('form[data-lgre-login-locked="1"]');

        forEachNodeList(lockedForms, function (form) {
            if (!isElementorLoginForm(form)) {
                return;
            }

            checkLockoutStatus(form, getSubmitButton(form), form.querySelector('.lgre-login-lockout-countdown'));
        });
    }

    if (canUseLockoutStatusAjax()) {
        window.addEventListener('focus', syncVisibleLockouts);
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden) {
                syncVisibleLockouts();
            }
        });
    }

    function setupLoginWidgets() {
        var loginForms = collectLoginForms();
        if (!loginForms.length) {
            return;
        }
        if (ipPolicy && !ipPolicy.isResolved()) {
            ipPolicy.getRequired().then(function (required) {
                isWhitelisted = !required;
                setupLoginWidgets();
            });
            return;
        }
        if (ipPolicy) {
            isWhitelisted = !ipPolicy.isRequired();
        }

        forEachNodeList(loginForms, function (form) {
            setupLoginForm(form);
        });
    }

    function navigateLogoutInCurrentWindow(url) {
        if (window.location && typeof window.location.assign === 'function') {
            window.location.assign(url);
            return;
        }

        window.location.href = url;
    }

    function setupLogoutLinks() {
        var logoutLinks = document.querySelectorAll('.elementor-widget-login a');

        forEachNodeList(logoutLinks, function (link) {
            if (!link || !link.href || link.getAttribute('data-lgre-logout-ready') === '1') {
                return;
            }

            if (link.href.indexOf('action=logout') === -1) {
                return;
            }

            link.setAttribute('data-lgre-logout-ready', '1');

            if (logoutRedirect) {
                // Elementor can render the logout link with target="_blank". The
                // configured plugin redirect must always complete in this tab.
                link.setAttribute('target', '_self');
            }

            link.addEventListener(
                'click',
                function (event) {
                    if (!logoutRedirect) {
                        return;
                    }

                    event.preventDefault();
                    event.stopImmediatePropagation();
                    link.setAttribute('target', '_self');

                    if (typeof window.URL === 'function') {
                        try {
                            var url = new URL(link.href, window.location.origin);
                            var currentRedirect = url.searchParams.get('redirect_to');
                            var shouldOverride = false;

                            if (!currentRedirect) {
                                shouldOverride = true;
                            } else {
                                try {
                                    var u1 = new URL(window.location.href, window.location.origin);
                                    var u2 = new URL(currentRedirect, window.location.origin);
                                    var path1 = (u1.origin + u1.pathname).replace(/\/$/, '');
                                    var path2 = (u2.origin + u2.pathname).replace(/\/$/, '');

                                    if (path1 === path2) {
                                        shouldOverride = true;
                                    }
                                } catch (e) {
                                }
                            }

                            if (shouldOverride) {
                                url.searchParams.set('redirect_to', logoutRedirect);
                            }

                            navigateLogoutInCurrentWindow(url.toString());
                            return;
                        } catch (err) {
                        }
                    }

                    if (link.href.indexOf('redirect_to') === -1) {
                        var separator = link.href.indexOf('?') === -1 ? '?' : '&';
                        navigateLogoutInCurrentWindow(link.href + separator + 'redirect_to=' + encodeURIComponent(logoutRedirect));
                    } else {
                        navigateLogoutInCurrentWindow(link.href);
                    }
                },
                true
            );
        });
    }

    setupLoginWidgets();
    setupLogoutLinks();

    if (typeof window.MutationObserver === 'function') {
        var observer = new window.MutationObserver(function (mutations) {
            for (var i = 0; i < mutations.length; i++) {
                var m = mutations[i];
                if (!m.addedNodes || !m.addedNodes.length) {
                    continue;
                }

                for (var j = 0; j < m.addedNodes.length; j++) {
                    var node = m.addedNodes[j];
                    if (!node || node.nodeType !== 1) {
                        continue;
                    }

                    cleanupNativeRecaptchaWidgets(node);

                    if (
                        (node.matches && (node.matches('.elementor-widget-login') || node.matches('form'))) ||
                        (node.querySelector && (node.querySelector('.elementor-widget-login') || node.querySelector('form')))
                    ) {
                        setupLoginWidgets();
                        setupLogoutLinks();
                        break;
                    }
                }
            }
        });

        observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
    }
});
