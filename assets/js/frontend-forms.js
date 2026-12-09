(function (window, document) {
    'use strict';

    var settings  = window.LGRElementorFormsRecaptcha || {};
    var siteKey   = (typeof settings.siteKey === 'string') ? settings.siteKey : '';
    var alignment = (typeof settings.alignment === 'string') ? settings.alignment : 'left';
    var ipPolicy  = window.LGRERecaptchaIPPolicy || null;

    var renderedForms = (typeof window.WeakSet === 'function') ? new window.WeakSet() : [];

    var WRAPPER_ATTR = 'data-lgre-recaptcha';
    var WRAPPER_ATTR_VALUE = '1';

    var apiWaitTimer = null;
    var recaptchaApiLoading = false;
    var elementorHooked = false;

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

    function hasRendered(form) {
        if (!form) {
            return true;
        }

        if (renderedForms && typeof renderedForms.has === 'function') {
            return renderedForms.has(form);
        }

        return renderedForms.indexOf(form) !== -1;
    }

    function markRendered(form) {
        if (!form) {
            return;
        }

        if (renderedForms && typeof renderedForms.add === 'function') {
            renderedForms.add(form);
            return;
        }

        renderedForms.push(form);
    }

    function hasNativeElementorRecaptcha(form) {
        if (!form || typeof form.querySelector !== 'function') {
            return false;
        }

        return !!form.querySelector(
            '.elementor-field-type-recaptcha, ' +
            '.elementor-field-type-recaptcha_v3, ' +
            '[data-field-type="recaptcha"], ' +
            '[data-field-type="recaptcha_v3"]'
        );
    }

    function cleanupOwnRecaptchaArtifacts(form) {
        if (!form || typeof form.querySelectorAll !== 'function') {
            return;
        }

        var wrappers = form.querySelectorAll('[' + WRAPPER_ATTR + '="' + WRAPPER_ATTR_VALUE + '"]');
        Array.prototype.forEach.call(wrappers, function (wrapper) {
            if (wrapper && wrapper.parentNode) {
                wrapper.parentNode.removeChild(wrapper);
            }
        });

        var fields = form.querySelectorAll('[data-lgre-recaptcha-field="1"]');
        Array.prototype.forEach.call(fields, function (field) {
            if (field && field.parentNode) {
                field.parentNode.removeChild(field);
            }
        });
    }

    function ensureHiddenInput(form, name) {
        if (!form || typeof form.querySelector !== 'function') {
            return null;
        }

        var input = form.querySelector('input[name="' + name + '"][data-lgre-recaptcha-field="1"]');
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

    function setFormStatus(form, value) {
        var input = ensureHiddenInput(form, 'lgre_recaptcha_status');
        if (input) {
            input.value = value;
        }
    }

    function hasRecaptchaRenderer() {
        return !!(
            window.grecaptcha &&
            typeof window.grecaptcha.render === 'function'
        );
    }

    function getRecaptchaScriptRenderMode(script) {
        var src = script && typeof script.getAttribute === 'function' ? script.getAttribute('src') : '';
        var match;

        if (typeof src !== 'string' || src === '') {
            return '';
        }

        match = src.match(/[?&]render=([^&#]*)/i);
        if (!match || typeof match[1] !== 'string') {
            return '';
        }

        try {
            return decodeURIComponent(match[1]).toLowerCase();
        } catch (e) {
            return String(match[1]).toLowerCase();
        }
    }

    function getExistingRecaptchaScripts() {
        var scripts = document.querySelectorAll('script[src*="/recaptcha/api.js"]');
        var compatible = [];

        if (!scripts || !scripts.length) {
            return compatible;
        }

        Array.prototype.forEach.call(scripts, function (script) {
            var renderMode = getRecaptchaScriptRenderMode(script);

            if (renderMode === '' || renderMode === 'explicit' || renderMode === 'onload') {
                compatible.push(script);
            }
        });

        return compatible;
    }

    function hookExistingRecaptchaScripts() {
        var scripts = getExistingRecaptchaScripts();

        Array.prototype.forEach.call(scripts, function (script) {
            if (!script || script.getAttribute('data-lgre-load-hooked') === '1') {
                return;
            }

            script.setAttribute('data-lgre-load-hooked', '1');
            script.addEventListener('load', function () {
                recaptchaApiLoading = false;
                initRecaptcha(document);
            });
            script.addEventListener('error', function () {
                recaptchaApiLoading = false;
                markFormsAsWidgetError(document);
            });
        });

        return scripts.length > 0;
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

    function collectElementorForms(root) {
        var scope = (root && root.nodeType === 1) ? root : document;
        var forms = [];

        if (
            scope.tagName &&
            String(scope.tagName).toLowerCase() === 'form' &&
            scope.classList &&
            scope.classList.contains('elementor-form') &&
            scope.closest &&
            scope.closest('.elementor-widget-form')
        ) {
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

    function markFormsAsWidgetError(root) {
        var forms = collectElementorForms(root);

        Array.prototype.forEach.call(forms, function (form) {
            if (!hasNativeElementorRecaptcha(form) && !hasRendered(form)) {
                setFormStatus(form, 'widget_error');
            }
        });
    }

    function alignRenderedWidget(form, wrapper) {
        if (!form || !wrapper || alignment !== 'left') {
            return;
        }

        if (typeof window.requestAnimationFrame !== 'function') {
            return;
        }

        window.requestAnimationFrame(function () {
            window.requestAnimationFrame(function () {
                var refInput = form.querySelector('.elementor-field-group:not(.lgre-recaptcha-wrapper) .elementor-field');
                var iframe = wrapper.querySelector('iframe');

                if (!refInput || !iframe || typeof refInput.getBoundingClientRect !== 'function' || typeof iframe.getBoundingClientRect !== 'function') {
                    return;
                }

                var delta = refInput.getBoundingClientRect().left - iframe.getBoundingClientRect().left;
                var dpr = window.devicePixelRatio || 1;
                delta = Math.round(delta * dpr) / dpr;

                if (delta) {
                    wrapper.style.transform = 'scale(var(--lgre-recaptcha-v2-scale, 0.90)) translateX(' + delta + 'px)';
                }
            });
        });
    }

    function renderRecaptchaForForm(form) {
        if (!form || !siteKey || !hasRecaptchaRenderer()) {
            return;
        }

        if (hasNativeElementorRecaptcha(form)) {
            markRendered(form);
            return;
        }

        if (hasRendered(form)) {
            return;
        }

        var existingWrapper = form.querySelector('[' + WRAPPER_ATTR + '="' + WRAPPER_ATTR_VALUE + '"]');
        if (existingWrapper) {
            cleanupOwnRecaptchaArtifacts(form);
        }

        setFormStatus(form, 'loading');

        var wrapper = document.createElement('div');
        var alignClass = 'lgre-align-' + alignment;
        wrapper.className = 'elementor-field-group elementor-column elementor-col-100 lgre-recaptcha-wrapper ' + alignClass;
        wrapper.setAttribute('tabindex', '-1');
        wrapper.setAttribute(WRAPPER_ATTR, WRAPPER_ATTR_VALUE);
        wrapper.setAttribute('data-lgre-rendered', '0');

        var submit =
            form.querySelector('.elementor-field-type-submit') ||
            form.querySelector('button[type="submit"]') ||
            form.lastElementChild;

        if (submit && submit.parentNode) {
            submit.parentNode.insertBefore(wrapper, submit);
        } else {
            form.appendChild(wrapper);
        }

        function performRender() {
            if (!wrapper.parentNode || !hasRecaptchaRenderer()) {
                setFormStatus(form, 'widget_error');
                return;
            }

            try {
                var widgetId = window.grecaptcha.render(wrapper, {
                    sitekey: siteKey,
                    isolated: true,
                    callback: function (token) {
                        setFormStatus(form, 'ok');
                        if (ipPolicy && typeof ipPolicy.notifyRecaptchaSolved === 'function') {
                            ipPolicy.notifyRecaptchaSolved(form, token);
                        }
                    },
                    'expired-callback': function () {
                        setFormStatus(form, 'expired');
                    },
                    'error-callback': function () {
                        setFormStatus(form, 'widget_error');
                    }
                });

                wrapper.setAttribute('data-lgre-rendered', '1');
                wrapper.setAttribute('data-lgre-widget-id', String(widgetId));
                setFormStatus(form, 'ready');
                markRendered(form);
                var attemptPending = false;
                function resetAfterAttempt(event) {
                    attemptPending = false;
                    // Wait until the browser has cleared the form's response fields.
                    window.setTimeout(function () {
                        if ((event && event.defaultPrevented) || !wrapper.parentNode || hasNativeElementorRecaptcha(form)) {
                            return;
                        }

                        try {
                            if (!window.grecaptcha || typeof window.grecaptcha.reset !== 'function') {
                                setFormStatus(form, 'widget_error');
                                return;
                            }
                            window.grecaptcha.reset(widgetId);
                            setFormStatus(form, 'ready');
                        } catch (e) {
                            setFormStatus(form, 'widget_error');
                        }
                    }, 0);
                }
                form.addEventListener('reset', resetAfterAttempt);
                form.addEventListener('submit', function () {
                    attemptPending = true;
                }, true);
                if (window.jQuery && typeof window.jQuery === 'function') {
                    window.jQuery(form).on('submit_error.lgreV2', function () {
                        if (attemptPending) {
                            resetAfterAttempt();
                        }
                    });
                }
                // Elementor may render transport errors without emitting submit_error.
                if (typeof window.MutationObserver === 'function') {
                    var errorObserver = new window.MutationObserver(function (mutations) {
                        if (!attemptPending) {
                            return;
                        }
                        for (var i = 0; i < mutations.length; i++) {
                            var nodes = mutations[i].addedNodes || [];
                            for (var j = 0; j < nodes.length; j++) {
                                var node = nodes[j];
                                if (node.nodeType === 1 && (
                                    (node.matches && node.matches('.elementor-message-danger, .elementor-error')) ||
                                    (node.querySelector && node.querySelector('.elementor-message-danger, .elementor-error'))
                                )) {
                                    resetAfterAttempt();
                                    return;
                                }
                            }
                        }
                    });
                    errorObserver.observe(form, { childList: true, subtree: true });
                }
                alignRenderedWidget(form, wrapper);
            } catch (e) {
                setFormStatus(form, 'widget_error');
                if (wrapper.parentNode) {
                    wrapper.parentNode.removeChild(wrapper);
                }
            }
        }

        if (typeof window.grecaptcha.ready === 'function') {
            window.grecaptcha.ready(performRender);
        } else {
            performRender();
        }
    }

    function hasFormNeedingRecaptcha(root) {
        if (!siteKey) {
            return false;
        }

        var forms = collectElementorForms(root);
        for (var i = 0; i < forms.length; i++) {
            if (!hasRendered(forms[i]) && !hasNativeElementorRecaptcha(forms[i])) {
                return true;
            }
        }

        return false;
    }

    function loadRecaptchaApiIfNeeded(root) {
        if (!siteKey || hasRecaptchaRenderer() || recaptchaApiLoading || !hasFormNeedingRecaptcha(root)) {
            return;
        }

        if (hookExistingRecaptchaScripts()) {
            recaptchaApiLoading = true;
            startApiWait();
            return;
        }

        recaptchaApiLoading = true;
        window.lgreFormsRecaptchaOnLoad = function () {
            recaptchaApiLoading = false;
            initRecaptcha(document);
        };

        var script = document.createElement('script');
        script.id = 'lgre-google-recaptcha-v2-forms';
        script.src = 'https://www.google.com/recaptcha/api.js?onload=lgreFormsRecaptchaOnLoad&render=explicit';
        script.async = true;
        script.defer = true;
        script.onerror = function () {
            recaptchaApiLoading = false;
            markFormsAsWidgetError(document);
        };

        (document.head || document.documentElement).appendChild(script);
    }

    function renderRecaptchaForAllForms(root) {
        if (!hasRecaptchaRenderer() || !siteKey) {
            return;
        }

        var forms = collectElementorForms(root);
        if (!forms.length) {
            return;
        }

        Array.prototype.forEach.call(forms, function (form) {
            renderRecaptchaForForm(form);
        });
    }

    function startApiWait() {
        if (apiWaitTimer) {
            return;
        }

        var tries = 0;
        apiWaitTimer = window.setInterval(function () {
            tries++;

            if (hasRecaptchaRenderer()) {
                window.clearInterval(apiWaitTimer);
                apiWaitTimer = null;
                recaptchaApiLoading = false;
                initRecaptcha(document);
                return;
            }

            if (tries > 150) {
                window.clearInterval(apiWaitTimer);
                apiWaitTimer = null;
                recaptchaApiLoading = false;
                markFormsAsWidgetError(document);
            }
        }, 100);
    }

    function initRecaptcha(root) {
        if (isElementorEditor() || !siteKey) {
            return;
        }
        if (ipPolicy && !ipPolicy.isResolved()) {
            if (hasFormNeedingRecaptcha(root || document)) {
                ipPolicy.getRequired().then(function () { initRecaptcha(document); });
            }
            return;
        }
        if (ipPolicy && !ipPolicy.isRequired()) {
            return;
        }

        if (!hasRecaptchaRenderer()) {
            loadRecaptchaApiIfNeeded(root || document);
            startApiWait();
            return;
        }

        renderRecaptchaForAllForms(root || document);
    }

    function hookElementorFrontend() {
        if (
            elementorHooked ||
            !window.elementorFrontend ||
            !window.elementorFrontend.hooks ||
            typeof window.elementorFrontend.hooks.addAction !== 'function'
        ) {
            return;
        }

        elementorHooked = true;
        window.elementorFrontend.hooks.addAction('frontend/element_ready/form.default', function (scope) {
            var root = scope && scope[0] ? scope[0] : document;
            initRecaptcha(root);
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        hookElementorFrontend();
        initRecaptcha(document);
    });

    window.addEventListener('load', function () {
        hookElementorFrontend();
        initRecaptcha(document);
    });

    window.addEventListener('elementor/frontend/init', function () {
        hookElementorFrontend();
        initRecaptcha(document);
    });

    document.addEventListener('elementor/popup/show', function () {
        initRecaptcha(document);
    });

    if (window.jQuery && typeof window.jQuery === 'function') {
        window.jQuery(window).on('elementor/frontend/init', function () {
            hookElementorFrontend();
            initRecaptcha(document);
        });

        window.jQuery(document).on('elementor/popup/show', function () {
            initRecaptcha(document);
        });
    }

    if (typeof window.MutationObserver === 'function') {
        var observer = new window.MutationObserver(function (mutations) {
            if (isElementorEditor()) {
                return;
            }

            for (var i = 0; i < mutations.length; i++) {
                var mutation = mutations[i];
                if (!mutation.addedNodes || !mutation.addedNodes.length) {
                    continue;
                }

                for (var j = 0; j < mutation.addedNodes.length; j++) {
                    var node = mutation.addedNodes[j];
                    if (!node || node.nodeType !== 1) {
                        continue;
                    }

                    if (
                        (node.matches && node.matches('.elementor-widget-form, .elementor-widget-form form.elementor-form')) ||
                        (node.querySelector && node.querySelector('.elementor-widget-form form.elementor-form'))
                    ) {
                        initRecaptcha(node);
                    }
                }
            }
        });

        observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
    }

    hookElementorFrontend();
    initRecaptcha(document);
})(window, document);
