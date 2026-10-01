/* global LGREAtomicForms */
(function (window, document) {
    'use strict';

    var config = window.LGREAtomicForms || {};
    var selector = 'form[data-element_type="e-form"]';
    var forms = new WeakSet();
    var apiPromise = null;
    var v3 = config.type === 'v3';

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
            function poll() {
                if (apiReady()) {
                    resolve();
                } else if (Date.now() - started >= 10000) {
                    reject(new Error('reCAPTCHA unavailable'));
                } else {
                    window.setTimeout(poll, 100);
                }
            }
            // Share the Google API with classic Elementor forms on the same page.
            if (!document.querySelector('script[src*="/recaptcha/api.js"], script[src*="/recaptcha/enterprise.js"]')) {
                var script = document.createElement('script');
                script.src = 'https://www.google.com/recaptcha/api.js?render=' + (v3 ? encodeURIComponent(config.siteKey) : 'explicit');
                script.async = true;
                script.defer = true;
                (document.head || document.documentElement).appendChild(script);
            }
            poll();
        }).catch(function (error) {
            apiPromise = null;
            throw error;
        });
        return apiPromise;
    }

    function setup(form) {
        if (forms.has(form) || isEditor() || !config.siteKey) {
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

        function error(text) {
            token.value = '';
            status.value = 'widget_error';
            message.textContent = text || config.errorMessage;
            message.hidden = false;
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
                    target.style.display = 'flex';
                    target.style.justifyContent = config.align === 'right' ? 'flex-end' : (config.align === 'center' ? 'center' : 'flex-start');
                    wrapper.insertBefore(target, message);
                    try {
                        widget = window.grecaptcha.render(target, {
                            sitekey: config.siteKey,
                            isolated: true,
                            callback: function (response) {
                                token.value = typeof response === 'string' ? response : '';
                                status.value = 'ok';
                                clearMessage();
                            },
                            'expired-callback': function () {
                                token.value = '';
                                status.value = 'expired';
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
                error(config.missingMessage);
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
