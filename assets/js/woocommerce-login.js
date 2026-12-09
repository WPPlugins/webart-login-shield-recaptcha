(function (window, document) {
    'use strict';

    var config = window.LGREWooLoginRecaptcha || {};
    var siteKey = typeof config.siteKey === 'string' ? config.siteKey : '';
    var type = config.type === 'v3' ? 'v3' : 'v2';
    var action = typeof config.action === 'string' ? config.action : 'wc_login';
    var tokenName = typeof config.tokenName === 'string' ? config.tokenName : 'lgre_form_recaptcha_token';
    var wrappers = [];
    var processedWrappers = new WeakSet();
    var apiWaitStarted = false;
    var ipPolicy = window.LGRERecaptchaIPPolicy;

    if (!siteKey) {
        return;
    }

    function apiReady() {
        return !!(window.grecaptcha && (
            type === 'v2' ? typeof window.grecaptcha.render === 'function' :
            typeof window.grecaptcha.execute === 'function' && typeof window.grecaptcha.ready === 'function'
        ));
    }

    function reportError(form, message) {
        var wrapper = form.querySelector('.lgre-wc-login-captcha');
        if (!wrapper) {
            return;
        }
        var error = wrapper.nextElementSibling;
        if (!error || !error.classList.contains('lgre-wc-login-error')) {
            error = document.createElement('div');
            error.className = 'lgre-wc-login-error';
            error.setAttribute('role', 'alert');
            error.style.margin = '6px 0';
            error.style.color = '#b32d2e';
            wrapper.parentNode.insertBefore(error, wrapper.nextSibling);
        }
        error.textContent = message || '';
        error.hidden = !message;
    }

    function findForms(root) {
        wrappers = wrappers.filter(function (entry) { return document.documentElement.contains(entry.wrapper); });
        var added = [];
        var scope = root && root.querySelectorAll ? root : document;
        var nodes = scope.querySelectorAll('[data-lgre-wc-login="1"]');
        function addWrapper(wrapper) {
            var form = wrapper.closest ? wrapper.closest('form') : null;
            if (!form || !form.classList.contains('woocommerce-form-login')) {
                return;
            }
            if (processedWrappers.has(wrapper)) {
                return;
            }
            var input = wrapper.querySelector('input[name="' + tokenName + '"]');
            if (!input) {
                return;
            }
            processedWrappers.add(wrapper);
            var entry = { form: form, wrapper: wrapper, input: input, widgetId: null, busy: false, allowSubmit: false };
            wrappers.push(entry);
            added.push(entry);
        }
        if (scope.nodeType === 1 && scope.matches && scope.matches('[data-lgre-wc-login="1"]')) {
            addWrapper(scope);
        }
        Array.prototype.forEach.call(nodes, addWrapper);
        return added;
    }

    function prepareV2(entry) {
        var widget = entry.wrapper.querySelector('.lgre-wc-login-widget');
        if (!widget || entry.widgetId !== null) {
            return;
        }
        try {
            entry.widgetId = window.grecaptcha.render(widget, {
                sitekey: siteKey,
                callback: function (token) {
                    entry.input.value = typeof token === 'string' ? token : '';
                    if (ipPolicy && typeof ipPolicy.notifyRecaptchaSolved === 'function') {
                        ipPolicy.notifyRecaptchaSolved(entry.form, entry.input.value);
                    }
                    reportError(entry.form, '');
                },
                'expired-callback': function () {
                    entry.input.value = '';
                },
                'error-callback': function () {
                    entry.input.value = '';
                    reportError(entry.form, config.errorMessage);
                }
            });
        } catch (e) {
            reportError(entry.form, config.errorMessage);
        }
    }

    function prepareV2WhenVisible(entry) {
        if (entry.widgetId !== null) {
            return;
        }
        if (entry.form.getClientRects().length > 0 || typeof window.IntersectionObserver !== 'function') {
            prepareV2(entry);
            return;
        }
        var observer = new window.IntersectionObserver(function (entries) {
            if (entries.some(function (item) { return item.isIntersecting; })) {
                observer.disconnect();
                prepareV2(entry);
            }
        });
        observer.observe(entry.wrapper);
    }

    function prepareHandlers(entry) {
        entry.form.addEventListener('submit', function (event) {
            if (ipPolicy && ipPolicy.isResolved() && !ipPolicy.isRequired()) {
                entry.input.value = '';
                return;
            }

            if (entry.allowSubmit) {
                return;
            }

            if (type === 'v2') {
                var response = '';
                if (apiReady() && entry.widgetId !== null && typeof window.grecaptcha.getResponse === 'function') {
                    try {
                        response = window.grecaptcha.getResponse(entry.widgetId) || '';
                    } catch (e) {
                        response = '';
                    }
                }
                entry.input.value = response;
                if (!response) {
                    event.preventDefault();
                    event.stopImmediatePropagation();
                    reportError(entry.form, config.missingMessage);
                }
                return;
            }

            event.preventDefault();
            event.stopImmediatePropagation();
            if (entry.busy) {
                return;
            }
            entry.busy = true;
            entry.input.value = '';
            reportError(entry.form, '');

            var finished = false;
            var timer = window.setTimeout(function () { finish(''); }, 12000);
            var submitter = event.submitter || entry.form.querySelector('button[name="login"], input[name="login"]');

            function finish(token) {
                if (finished) {
                    return;
                }
                finished = true;
                window.clearTimeout(timer);
                entry.busy = false;
                if (typeof token !== 'string' || !token) {
                    reportError(entry.form, config.errorMessage);
                    return;
                }
                entry.input.value = token;
                window.setTimeout(function () {
                    entry.allowSubmit = true;
                    try {
                        if (typeof entry.form.requestSubmit === 'function') {
                            entry.form.requestSubmit(submitter || undefined);
                        } else if (submitter && typeof submitter.click === 'function' && !submitter.disabled) {
                            submitter.click();
                        } else {
                            var fallback = document.createElement('button');
                            fallback.type = 'submit';
                            fallback.name = 'login';
                            fallback.value = '1';
                            fallback.hidden = true;
                            entry.form.appendChild(fallback);
                            try {
                                fallback.click();
                            } finally {
                                entry.form.removeChild(fallback);
                            }
                        }
                    } catch (e) {
                        reportError(entry.form, config.errorMessage);
                    } finally {
                        entry.allowSubmit = false;
                    }
                }, 0);
            }

            function requestTokenWhenReady() {
                if (finished) {
                    return;
                }
                if (!apiReady()) {
                    window.setTimeout(requestTokenWhenReady, 100);
                    return;
                }
                try {
                    window.grecaptcha.ready(function () {
                        if (finished) {
                            return;
                        }
                        try {
                            var promise = window.grecaptcha.execute(siteKey, { action: action });
                            if (promise && typeof promise.then === 'function') {
                                promise.then(finish, function () { finish(''); });
                            } else {
                                finish('');
                            }
                        } catch (e) {
                            finish('');
                        }
                    });
                } catch (e) {
                    finish('');
                }
            }
            requestTokenWhenReady();
        }, true);
    }

    function initialize(root) {
        var added = findForms(root);
        if (!added.length) {
            return;
        }
        added.forEach(prepareHandlers);
        if (ipPolicy && typeof ipPolicy.getRequired === 'function') {
            ipPolicy.getRequired().then(function (required) {
                added.forEach(function (entry) {
                    if (type === 'v2') {
                        entry.wrapper.hidden = !required;
                    }
                });
                if (required) {
                    initializeRecaptcha(added);
                }
            });
            return;
        }
        added.forEach(function (entry) { entry.wrapper.hidden = false; });
        initializeRecaptcha(added);
    }

    function initializeRecaptcha(added) {
        if (apiReady()) {
            if (type === 'v2') {
                added.forEach(prepareV2WhenVisible);
            }
            return;
        }
        if (apiWaitStarted) {
            return;
        }
        apiWaitStarted = true;

        var tries = 0;
        function ready() {
            if (apiReady()) {
                apiWaitStarted = false;
                if (type === 'v2') {
                    wrappers.forEach(prepareV2WhenVisible);
                }
                return;
            }
            tries += 1;
            if (tries < 120) {
                window.setTimeout(ready, 100);
            } else {
                apiWaitStarted = false;
                wrappers.forEach(function (entry) { reportError(entry.form, config.errorMessage); });
            }
        }

        if (!apiReady() && !document.querySelector('script[src*="/recaptcha/api.js"]')) {
            var script = document.createElement('script');
            script.async = true;
            script.defer = true;
            script.src = type === 'v2' ?
                'https://www.google.com/recaptcha/api.js?render=explicit' :
                'https://www.google.com/recaptcha/api.js?render=' + encodeURIComponent(siteKey);
            if (type === 'v3') {
                script.addEventListener('error', function () {
                    script.setAttribute('data-lgre-api-error', '1');
                }, { once: true });
            }
            document.head.appendChild(script);
        }
        ready();
    }

    function start() {
        initialize();

        if (window.jQuery && typeof window.jQuery === 'function') {
            window.jQuery(document).on('elementor/popup/show', initialize);
        }

        if (typeof window.MutationObserver === 'function') {
            var selector = '[data-lgre-wc-login="1"]';
            var observer = new window.MutationObserver(function (mutations) {
                for (var i = 0; i < mutations.length; i++) {
                    var nodes = mutations[i].addedNodes;
                    for (var j = 0; j < nodes.length; j++) {
                        var node = nodes[j];
                        if (node.nodeType === 1 && (
                            (node.matches && node.matches(selector)) ||
                            (node.querySelector && node.querySelector(selector))
                        )) {
                            initialize(node);
                        }
                    }
                }
            });
            observer.observe(document.body || document.documentElement, { childList: true, subtree: true });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start, { once: true });
    } else {
        start();
    }
})(window, document);
