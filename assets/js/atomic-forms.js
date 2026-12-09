(function (window, document) {
    'use strict';

    var config = window.LGREAtomicForms || {};
    var selector = 'form[data-element_type="e-form"]';
    var forms = new WeakSet();
    var apiPromise = null;
    var v3 = config.type === 'v3';
    var ipPolicy = window.LGRERecaptchaIPPolicy || null;

    function isEditor() {
        return window.location.href.indexOf('elementor-preview=') !== -1 ||
            (window.elementorFrontend && typeof window.elementorFrontend.isEditMode === 'function' && window.elementorFrontend.isEditMode());
    }

    function apiReady() {
        return window.grecaptcha && typeof window.grecaptcha.ready === 'function' &&
            typeof window.grecaptcha[v3 ? 'execute' : 'render'] === 'function';
    }

    function loadApi() {
        if (apiReady()) {
            return Promise.resolve();
        }
        if (apiPromise) {
            return apiPromise;
        }
        apiPromise = new Promise(function (resolve, reject) {
            var started = Date.now();
            var recoveryStarted = false;
            // Enterprise's grecaptcha.enterprise API cannot replace the classic grecaptcha API.
            var apiSelector = 'script[src*="/recaptcha/api.js"]';

            function hasUsableScript(scripts) {
                for (var i = 0; i < scripts.length; i++) {
                    if (scripts[i].getAttribute('data-lgre-api-error') !== '1' &&
                        scripts[i].getAttribute('data-lgre-error') !== '1') {
                        return true;
                    }
                }
                return false;
            }

            function appendApiScript(recovery) {
                var script = document.createElement('script');
                script.src = 'https://www.google.com/recaptcha/api.js?render=' + (v3 ? encodeURIComponent(config.siteKey) : 'explicit');
                script.async = true;
                script.defer = true;
                if (v3) {
                    if (recovery) {
                        var previous = document.getElementById('lgre-google-recaptcha-v3-dynamic');
                        if (previous && previous.parentNode) {
                            previous.parentNode.removeChild(previous);
                        }
                        script.id = 'lgre-google-recaptcha-v3-dynamic';
                        script.setAttribute('data-lgre-loaded', '0');
                        script.addEventListener('load', function () {
                            script.setAttribute('data-lgre-loaded', '1');
                        }, { once: true });
                    }
                    script.addEventListener('error', function () {
                        script.setAttribute('data-lgre-api-error', '1');
                        if (recovery) {
                            script.setAttribute('data-lgre-error', '1');
                        }
                    }, { once: true });
                }
                (document.head || document.documentElement).appendChild(script);
            }

            function poll() {
                if (apiReady()) {
                    resolve();
                } else if (Date.now() - started >= 10000) {
                    reject(new Error('reCAPTCHA unavailable'));
                } else {
                    if (v3 && !recoveryStarted) {
                        var scripts = document.querySelectorAll(apiSelector);
                        if (scripts.length && !hasUsableScript(scripts)) {
                            recoveryStarted = true;
                            appendApiScript(true);
                        }
                    }
                    window.setTimeout(poll, 100);
                }
            }

            // Share the Google API with classic Elementor forms on the same page.
            var scripts = document.querySelectorAll(apiSelector);
            if (!scripts.length) {
                appendApiScript();
            } else if (v3 && !hasUsableScript(scripts)) {
                recoveryStarted = true;
                appendApiScript(true);
            }
            poll();
        }).catch(function (error) {
            apiPromise = null;
            throw error;
        });
        return apiPromise;
    }

    function hasNativeRecaptcha(form) {
        // The native Elementor Pro score widget renders this server-generated element.
        return !!form.querySelector('[data-e-type="e-form-recaptcha-score"]');
    }

    function setup(form) {
        if (forms.has(form) || isEditor() || !config.siteKey || hasNativeRecaptcha(form)) {
            return;
        }
        forms.add(form);

        function hidden(name) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = name;
            input.value = '';
            // Atomic ignores ordinary hidden inputs when building form_fields[].
            input.setAttribute('data-interaction-id', name);
            input.setAttribute('data-lgre-recaptcha-field', '1');
            form.appendChild(input);
            return input;
        }

        var token = hidden('__lgre_atomic_token');
        var status = hidden('__lgre_atomic_status');
        var wrapper = document.createElement('div');
        wrapper.setAttribute('data-lgre-atomic-recaptcha', '1');
        wrapper.style.width = '100%';
        var message = document.createElement('div');
        message.setAttribute('role', 'alert');
        message.setAttribute('tabindex', '-1');
        message.hidden = true;
        var submit = form.querySelector('button[type="submit"], input[type="submit"]');
        if (submit && submit.parentNode) {
            submit.parentNode.insertBefore(wrapper, submit);
        } else {
            form.appendChild(wrapper);
        }
        wrapper.appendChild(message);

        var widget = null;
        var rendering = false;
        var pending = false;
        var releasing = false;
        var sent = false;

        function showMessage(text) {
            message.textContent = text || config.errorMessage;
            message.hidden = false;
        }

        function error(text) {
            token.value = '';
            status.value = 'widget_error';
            showMessage(text);
            message.focus();
        }

        function clearMessage() {
            message.textContent = '';
            message.hidden = true;
        }

        function resetToken() {
            token.value = '';
            status.value = '';
            if (widget !== null && window.grecaptcha && typeof window.grecaptcha.reset === 'function') {
                try {
                    window.grecaptcha.reset(widget);
                } catch (ignored) {
                    status.value = 'widget_error';
                }
            }
        }

        function renderV2() {
            if (rendering || widget !== null) {
                return;
            }
            rendering = true;
            loadApi().then(function () {
                window.grecaptcha.ready(function () {
                    rendering = false;
                    if (!form.isConnected || widget !== null) {
                        return;
                    }
                    var target = document.createElement('div');
                    target.className = 'lgre-v2-widget lgre-align-' + (config.align === 'right' ? 'right' : (config.align === 'center' ? 'center' : 'left'));
                    wrapper.insertBefore(target, message);
                    try {
                        widget = window.grecaptcha.render(target, {
                            sitekey: config.siteKey,
                            isolated: true,
                            callback: function (response) {
                                token.value = typeof response === 'string' ? response : '';
                                status.value = 'ok';
                                clearMessage();
                                if (ipPolicy && typeof ipPolicy.notifyRecaptchaSolved === 'function') {
                                    ipPolicy.notifyRecaptchaSolved(form, token.value);
                                }
                            },
                            'expired-callback': function () {
                                token.value = '';
                                status.value = 'expired';
                                showMessage(config.errorMessage);
                            },
                            'error-callback': function () { error(); }
                        });
                    } catch (failure) {
                        target.remove();
                        error();
                    }
                });
            }).catch(function () {
                rendering = false;
                error();
            });
        }

        function executeV3() {
            return new Promise(function (resolve, reject) {
                var settled = false;
                var timer = window.setTimeout(function () { finish(new Error('reCAPTCHA timeout')); }, 10000);
                function finish(failure, response) {
                    if (settled) {
                        return;
                    }
                    settled = true;
                    window.clearTimeout(timer);
                    if (failure) {
                        reject(failure);
                    } else {
                        resolve(response);
                    }
                }
                loadApi().then(function () {
                    window.grecaptcha.ready(function () {
                        if (settled) {
                            return;
                        }
                        try {
                            Promise.resolve(window.grecaptcha.execute(config.siteKey, { action: config.action })).then(function (response) {
                                finish(null, response);
                            }, finish);
                        } catch (failure) {
                            finish(failure);
                        }
                    });
                }).catch(finish);
            });
        }

        form.addEventListener('submit', function (event) {
            if (hasNativeRecaptcha(form)) {
                return;
            }
            if (releasing) {
                sent = true;
                return;
            }
            if (pending || form.getAttribute('data-atomic-form-submitting')) {
                event.preventDefault();
                event.stopImmediatePropagation();
                return;
            }
            clearMessage();
            if (!v3 && token.value && status.value === 'ok') {
                sent = true;
                return;
            }
            event.preventDefault();
            event.stopImmediatePropagation();
            if (!v3) {
                if (status.value === 'expired') {
                    showMessage(config.errorMessage);
                    message.focus();
                } else {
                    error(config.missingMessage);
                }
                renderV2();
                return;
            }
            pending = true;
            token.value = '';
            var submitter = event.submitter;
            executeV3().then(function (response) {
                if (typeof response !== 'string' || !response || !form.isConnected) {
                    throw new Error('Invalid reCAPTCHA response');
                }
                token.value = response;
                status.value = 'ok';
                releasing = true;
                try {
                    if (typeof form.requestSubmit === 'function') {
                        if (submitter && submitter.form === form && !submitter.disabled) {
                            form.requestSubmit(submitter);
                        } else {
                            form.requestSubmit();
                        }
                    } else {
                        form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
                    }
                } finally {
                    releasing = false;
                }
            }).catch(function () { error(); }).then(function () {
                pending = false;
            });
        }, true);

        // Google tokens are single-use, including when Elementor rejects a field.
        new MutationObserver(function () {
            if (sent && !form.getAttribute('data-atomic-form-submitting')) {
                sent = false;
                resetToken();
            }
        }).observe(form, { attributes: true, attributeFilter: ['data-atomic-form-submitting'] });
        form.addEventListener('reset', function () { resetToken(); clearMessage(); });
        if (!v3) {
            renderV2();
        }
    }

    function scan(root) {
        if (isEditor()) {
            return;
        }
        if (!((root.matches && root.matches(selector)) || (root.querySelector && root.querySelector(selector)))) {
            return;
        }
        if (ipPolicy && !ipPolicy.isResolved()) {
            ipPolicy.getRequired().then(function () { scan(document); });
            return;
        }
        if (ipPolicy && !ipPolicy.isRequired()) {
            return;
        }
        if (root.matches && root.matches(selector)) {
            setup(root);
        }
        if (root.querySelectorAll) {
            Array.prototype.forEach.call(root.querySelectorAll(selector), setup);
        }
    }

    function init() {
        if (isEditor() || !config.siteKey || !document.documentElement) {
            return;
        }
        scan(document);
        new MutationObserver(function (mutations) {
            mutations.forEach(function (mutation) {
                Array.prototype.forEach.call(mutation.addedNodes, function (node) {
                    if (node.nodeType === 1) {
                        scan(node);
                    }
                });
            });
        }).observe(document.documentElement, { childList: true, subtree: true });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})(window, document);
