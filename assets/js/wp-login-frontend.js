(function () {
    'use strict';

    function init() {
        var config = window.LGRENativeLoginRecaptcha || {};
        var siteKey = typeof config.siteKey === 'string' ? config.siteKey : '';
        var type = config.type === 'v3' ? 'v3' : 'v2';
        var ipPolicy = window.LGRERecaptchaIPPolicy;
        var wrappers = document.querySelectorAll('[data-lgre-native-login="1"]');

        if (!siteKey || !wrappers.length) {
            return;
        }

        Array.prototype.forEach.call(wrappers, function (wrapper) {
            var form = wrapper.closest('form');
            if (!form || !form.querySelector('input[name="log"]') || !form.querySelector('input[name="pwd"]')) {
                return;
            }

            var status = wrapper.querySelector('input[name="lgre_recaptcha_status"]');
            var notice = null;
            var widgetId = null;
            var tokenInput = null;
            var pending = false;
            var resubmitting = false;

            function showError(message) {
                if (!notice) {
                    notice = document.createElement('p');
                    notice.setAttribute('role', 'alert');
                    wrapper.appendChild(notice);
                }
                notice.textContent = message;
            }

            function clearError() {
                if (notice) {
                    notice.textContent = '';
                }
            }

            if (type === 'v2') {
                var widget = wrapper.querySelector('[data-lgre-native-login-widget="1"]');
                if (!widget) {
                    return;
                }

                var attempts = 0;
                function render() {
                    if (!window.grecaptcha || typeof window.grecaptcha.render !== 'function') {
                        if (++attempts < 40) {
                            window.setTimeout(render, 150);
                        } else {
                            status.value = 'widget_error';
                        }
                        return;
                    }
                    try {
                        widgetId = window.grecaptcha.render(widget, {
                            sitekey: siteKey,
                            callback: function (token) {
                                status.value = 'ok';
                                if (ipPolicy && typeof ipPolicy.notifyRecaptchaSolved === 'function') {
                                    ipPolicy.notifyRecaptchaSolved(form, token);
                                }
                                clearError();
                            },
                            'expired-callback': function () { status.value = ''; },
                            'error-callback': function () {
                                status.value = 'widget_error';
                                showError(config.errorMessage);
                            }
                        });
                    } catch (error) {
                        status.value = 'widget_error';
                    }
                }
                if (ipPolicy && typeof ipPolicy.getRequired === 'function') {
                    ipPolicy.getRequired().then(function (required) {
                        wrapper.hidden = !required;
                        if (required) {
                            render();
                        }
                    });
                } else {
                    wrapper.hidden = false;
                    render();
                }

                form.addEventListener('submit', function (event) {
                    if (ipPolicy && ipPolicy.isResolved() && !ipPolicy.isRequired()) {
                        return;
                    }
                    var response = '';
                    if (widgetId !== null && window.grecaptcha && typeof window.grecaptcha.getResponse === 'function') {
                        try {
                            response = window.grecaptcha.getResponse(widgetId) || '';
                        } catch (error) {
                            response = '';
                        }
                    }
                    if (!response) {
                        event.preventDefault();
                        showError(status.value === 'widget_error'
                            ? (config.errorMessage)
                            : (config.missingMessage));
                    }
                });
                return;
            }

            tokenInput = document.createElement('input');
            tokenInput.type = 'hidden';
            tokenInput.name = 'g-recaptcha-response';
            form.appendChild(tokenInput);

            form.addEventListener('submit', function (event) {
                if (ipPolicy && ipPolicy.isResolved() && !ipPolicy.isRequired()) {
                    return;
                }
                if (resubmitting) {
                    return;
                }
                event.preventDefault();
                if (pending) {
                    return;
                }

                pending = true;
                tokenInput.value = '';
                status.value = '';
                clearError();

                var completed = false;
                var submitter = event.submitter || null;
                var timeout = window.setTimeout(fail, 10000);

                function fail() {
                    if (completed) {
                        return;
                    }
                    completed = true;
                    window.clearTimeout(timeout);
                    pending = false;
                    status.value = 'widget_error';
                    showError(config.errorMessage);
                }

                if (!window.grecaptcha || typeof window.grecaptcha.ready !== 'function' || typeof window.grecaptcha.execute !== 'function') {
                    fail();
                    return;
                }

                try {
                    window.grecaptcha.ready(function () {
                        if (completed) {
                            return;
                        }
                        var promise;
                        try {
                            promise = window.grecaptcha.execute(siteKey, { action: config.action || 'wp_login' });
                        } catch (error) {
                            fail();
                            return;
                        }
                        if (!promise || typeof promise.then !== 'function') {
                            fail();
                            return;
                        }
                        promise.then(function (token) {
                            if (completed) {
                                return;
                            }
                            if (typeof token !== 'string' || !token) {
                                fail();
                                return;
                            }
                            completed = true;
                            window.clearTimeout(timeout);
                            tokenInput.value = token;
                            status.value = 'ok';
                            resubmitting = true;
                            window.setTimeout(function () {
                                try {
                                    if (typeof form.requestSubmit === 'function') {
                                        form.requestSubmit(submitter || undefined);
                                    } else {
                                        form.submit();
                                    }
                                } finally {
                                    resubmitting = false;
                                    pending = false;
                                }
                            }, 0);
                        }, fail);
                    });
                } catch (error) {
                    fail();
                }
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})();
