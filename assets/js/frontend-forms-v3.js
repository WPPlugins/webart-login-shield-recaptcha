(function (window, document) {
    'use strict';

    var settings = window.LGRElementorFormsRecaptchaV3 || {};
    var siteKey  = (typeof settings.siteKey === 'string') ? settings.siteKey : '';
    var action   = (typeof settings.action === 'string') ? settings.action : 'elementor_form';
    var ipPolicy = window.LGRERecaptchaIPPolicy || null;

    var preparedForms = (typeof window.WeakSet === 'function') ? new window.WeakSet() : [];
    var pendingSubmissions = new WeakMap();

    function isElementorEditor() {
        try {
            if (window.location.href.indexOf('elementor-preview') !== -1) {
                return true;
            }
            if (window.elementorFrontend && window.elementorFrontend.isEditMode()) {
                return true;
            }
        } catch (e) {
        }
        return false;
    }

    function hasPrepared(form) {
        if (!form) {
            return true;
        }

        if (preparedForms && typeof preparedForms.has === 'function') {
            return preparedForms.has(form);
        }

        return preparedForms.indexOf(form) !== -1;
    }

    function markPrepared(form) {
        if (!form) {
            return;
        }

        if (preparedForms && typeof preparedForms.add === 'function') {
            preparedForms.add(form);
            return;
        }

        preparedForms.push(form);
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

    function cleanupRecaptchaFields(form) {
        if (!form || typeof form.querySelectorAll !== 'function') {
            return;
        }

        var fields = form.querySelectorAll(
            'input[name="lgre_recaptcha_status"], ' +
            'input[name="lgre_recaptcha_expected"], ' +
            'input[name="g-recaptcha-response"][data-lgre-recaptcha-field="1"]'
        );

        Array.prototype.forEach.call(fields, function (field) {
            if (field && field.parentNode) {
                field.parentNode.removeChild(field);
            }
        });

        form.removeAttribute('data-lgre-v3-submitting');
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
        if (!siteKey) {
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

    function getSubmitButton(form) {
        if (!form || typeof form.querySelector !== 'function') {
            return null;
        }

        return form.querySelector('button[type="submit"]') || form.querySelector('input[type="submit"]');
    }

    function submitForm(form, submitButton) {
        form.setAttribute('data-lgre-v3-submitting', '1');
        try {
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
        } finally {
            // Native validation may prevent the submit event from consuming this flag.
            form.removeAttribute('data-lgre-v3-submitting');
        }
    }

    function ensureHiddenInput(form, name) {
        var input = form.querySelector('input[name="' + name + '"]');
        if (input) {
            return input;
        }

        input = document.createElement('input');
        input.type = 'hidden';
        input.name = name;
        input.value = '';
        input.setAttribute('data-lgre-recaptcha-field', '1');
        form.appendChild(input);

        return input;
    }

    function isElementorLoginForm(form) {
        if (!form || typeof form.querySelector !== 'function') {
            return false;
        }

        if (form.closest && form.closest('.elementor-widget-login')) {
            return true;
        }

        if (form.classList && form.classList.contains('elementor-login')) {
            return true;
        }

        if (form.closest && form.closest('.elementor-widget-form')) {
            return false;
        }

        return !!(
            form.querySelector('input[name="log"]') &&
            form.querySelector('input[name="pwd"]')
        );
    }

    function pushUniqueForm(list, form) {
        if (!form || isElementorLoginForm(form)) {
            return;
        }

        for (var i = 0; i < list.length; i++) {
            if (list[i] === form) {
                return;
            }
        }

        list.push(form);
    }

    function cleanupNativeRecaptchaForms(root) {
        if (!root || root.nodeType !== 1) {
            return;
        }

        var nodes = [];
        var selector = '.elementor-field-type-recaptcha, .elementor-field-type-recaptcha_v3, .g-recaptcha, textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"]:not([data-lgre-recaptcha-field="1"])';

        if (root.matches && root.matches(selector)) {
            nodes.push(root);
        }

        if (root.querySelectorAll) {
            Array.prototype.forEach.call(root.querySelectorAll(selector), function (node) {
                nodes.push(node);
            });
        }

        Array.prototype.forEach.call(nodes, function (node) {
            var form = node && node.closest ? node.closest('form.elementor-form') : null;
            if (form && !isElementorLoginForm(form) && hasNativeElementorRecaptcha(form)) {
                cleanupRecaptchaFields(form);
                markPrepared(form);
            }
        });
    }

    function collectForms(root) {
        var scope = (root && root.nodeType === 1) ? root : document;
        var forms = [];

        if (scope.tagName && String(scope.tagName).toLowerCase() === 'form') {
            if (
                scope.classList &&
                scope.classList.contains('elementor-form') &&
                scope.closest &&
                scope.closest('.elementor-widget-form')
            ) {
                pushUniqueForm(forms, scope);
            }
        } else if (scope.matches && scope.matches('.elementor-widget-form form.elementor-form')) {
            pushUniqueForm(forms, scope);
        }

        if (scope.querySelectorAll) {
            var nodeList = scope.querySelectorAll('.elementor-widget-form form.elementor-form');
            if (nodeList && nodeList.length) {
                Array.prototype.forEach.call(nodeList, function (form) {
                    pushUniqueForm(forms, form);
                });
            }
        }

        return forms;
    }

    function setupForm(form) {
        if (!form || isElementorLoginForm(form)) {
            return;
        }

        if (hasNativeElementorRecaptcha(form)) {
            cleanupRecaptchaFields(form);
            markPrepared(form);
            return;
        }

        if (hasPrepared(form)) {
            return;
        }

        markPrepared(form);

        if (!siteKey) {
            return;
        }

        var tokenInput = ensureHiddenInput(form, 'g-recaptcha-response');
        var statusInput = ensureHiddenInput(form, 'lgre_recaptcha_status');
        var pending = false;

        loadRecaptchaApi(function () {});

        function setToken(value) {
            if (tokenInput) {
                tokenInput.value = value;
            }
        }

        function setStatus(value) {
            if (statusInput) {
                statusInput.value = value;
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

                if (pending) {
                    event.preventDefault();
                    event.stopImmediatePropagation();
                    return;
                }

                var submitButton = getSubmitButton(form);
                if (submitButton && submitButton.disabled) {
                    return;
                }

                event.preventDefault();
                event.stopImmediatePropagation();

                pending = true;
                setToken('');
                setStatus('');

                var completed = false;
                var executing = false;
                var timeoutId = window.setTimeout(function () { finish(''); }, 10000);
                var popup = form.closest('[id^="elementor-popup-modal-"]');
                pendingSubmissions.set(form, cancel);

                function cancel() {
                    completed = true;
                    pending = false;
                    window.clearTimeout(timeoutId);
                    pendingSubmissions.delete(form);
                }

                function finish(token) {
                    if (completed) {
                        return;
                    }
                    cancel();

                    if (!form.isConnected || (popup && !popup.getClientRects().length)) {
                        return;
                    }

                    if (hasNativeElementorRecaptcha(form)) {
                        cleanupRecaptchaFields(form);
                        return;
                    }

                    var valid = typeof token === 'string' && token !== '';
                    setToken(valid ? token : '');
                    setStatus(valid ? 'ok' : 'widget_error');
                    submitForm(form, submitButton);
                }

                loadRecaptchaApi(function (ready) {
                    if (completed || executing) {
                        return;
                    }
                    if (!ready || !hasGrecaptchaExecute()) {
                        finish('');
                        return;
                    }
                    executing = true;

                    try {
                        window.grecaptcha.ready(function () {
                            if (completed) {
                                return;
                            }
                            try {
                                window.grecaptcha.execute(siteKey, { action: action }).then(finish, function () {
                                    finish('');
                                });
                            } catch (e) {
                                finish('');
                            }
                        });
                    } catch (e) {
                        finish('');
                    }
                });
            },
            true
        );
    }

    function setupForms(root) {
        if (isElementorEditor()) {
            return;
        }

        var forms = collectForms(root);
        if (!forms.length) {
            return;
        }
        if (ipPolicy && !ipPolicy.isResolved()) {
            ipPolicy.getRequired().then(function () { setupForms(document); });
            return;
        }
        if (ipPolicy && !ipPolicy.isRequired()) {
            return;
        }

        Array.prototype.forEach.call(forms, function (form) {
            setupForm(form);
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            setupForms(document);
        }, { once: true });
    } else {
        setupForms(document);
    }

    window.addEventListener('load', function () {
        setupForms(document);
    });

    if (typeof window.jQuery === 'function') {
        window.jQuery(document).on('elementor/popup/hide', function (event, popupId) {
            var popup = document.getElementById('elementor-popup-modal-' + popupId);
            if (popup) {
                Array.prototype.forEach.call(popup.querySelectorAll('form'), function (form) {
                    var cancel = pendingSubmissions.get(form);
                    if (cancel) {
                        cancel();
                    }
                });
            }
        });
    }

    document.addEventListener('elementor/popup/show', function () {
        setupForms(document);
    });

    if (typeof window.MutationObserver === 'function') {
        var observer = new window.MutationObserver(function (mutations) {
            if (isElementorEditor()) {
                return;
            }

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

                    cleanupNativeRecaptchaForms(node);

                    if (
                        (node.matches && node.matches('.elementor-widget-form, .elementor-widget-form form.elementor-form')) ||
                        (node.querySelector && node.querySelector('.elementor-widget-form form.elementor-form'))
                    ) {
                        setupForms(node);
                    }
                }
            }
        });

        observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
    }
})(window, document);
