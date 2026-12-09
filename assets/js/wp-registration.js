(function (window, document) {
    'use strict';

    var config = window.LGREWPRegistrationRecaptcha || {};
    var siteKey = typeof config.siteKey === 'string' ? config.siteKey : '';
    var type = config.type === 'v3' ? 'v3' : 'v2';
    var form = document.getElementById('registerform');
    var wrapper = form ? form.querySelector('[data-lgre-wp-registration="1"]') : null;
    var token = wrapper ? wrapper.querySelector('input[name="lgre_form_recaptcha_token"]') : null;
    var widget = wrapper ? wrapper.querySelector('[data-lgre-wp-registration-widget="1"]') : null;
    var widgetId = null;
    var submitting = false;
    var pending = false;

    if (!siteKey || !form || !token) {
        return;
    }

    function showError(message) {
        var node = wrapper.querySelector('.lgre-wp-registration-error');
        if (!node) {
            node = document.createElement('p');
            node.className = 'lgre-wp-registration-error';
            node.setAttribute('role', 'alert');
            node.style.color = '#b32d2e';
            wrapper.appendChild(node);
        }
        node.textContent = message || '';
        node.hidden = !message;
    }

    function apiReady() {
        return !!(window.grecaptcha && (type === 'v2'
            ? typeof window.grecaptcha.render === 'function'
            : typeof window.grecaptcha.execute === 'function' && typeof window.grecaptcha.ready === 'function'));
    }

    if (type === 'v2') {
        if (!widget) {
            return;
        }
        var attempts = 0;
        function render() {
            if (!apiReady()) {
                if (++attempts < 120) {
                    window.setTimeout(render, 100);
                } else {
                    showError(config.errorMessage);
                }
                return;
            }
            try {
                widgetId = window.grecaptcha.render(widget, {
                    sitekey: siteKey,
                    callback: function (value) { token.value = value || ''; showError(''); },
                    'expired-callback': function () { token.value = ''; },
                    'error-callback': function () { token.value = ''; showError(config.errorMessage); }
                });
            } catch (e) {
                showError(config.errorMessage);
            }
        }
        render();
    }

    form.addEventListener('submit', function (event) {
        if (submitting) {
            return;
        }

        if (type === 'v2') {
            var response = '';
            if (apiReady() && widgetId !== null && typeof window.grecaptcha.getResponse === 'function') {
                try {
                    response = window.grecaptcha.getResponse(widgetId) || '';
                } catch (e) {
                    response = '';
                }
            }
            token.value = response;
            if (!response) {
                event.preventDefault();
                event.stopImmediatePropagation();
                showError(config.missingMessage);
            }
            return;
        }

        event.preventDefault();
        event.stopImmediatePropagation();
        if (pending) {
            return;
        }
        pending = true;
        token.value = '';
        showError('');

        var completed = false;
        var timer = window.setTimeout(function () { finish(''); }, 12000);
        var submitter = event.submitter || form.querySelector('#wp-submit');

        function finish(value) {
            if (completed) {
                return;
            }
            completed = true;
            window.clearTimeout(timer);
            pending = false;
            if (typeof value !== 'string' || !value.trim()) {
                showError(config.errorMessage);
                return;
            }
            token.value = value;
            window.setTimeout(function () {
                submitting = true;
                try {
                    if (typeof form.requestSubmit === 'function') {
                        form.requestSubmit(submitter || undefined);
                    } else if (submitter && typeof submitter.click === 'function') {
                        submitter.click();
                    } else {
                        showError(config.errorMessage);
                    }
                } catch (e) {
                    showError(config.errorMessage);
                } finally {
                    submitting = false;
                }
            }, 0);
        }

        function requestToken() {
            if (completed) {
                return;
            }
            if (!apiReady()) {
                window.setTimeout(requestToken, 100);
                return;
            }
            try {
                window.grecaptcha.ready(function () {
                    if (completed) {
                        return;
                    }
                    try {
                        var result = window.grecaptcha.execute(siteKey, { action: config.action || 'wp_register' });
                        if (result && typeof result.then === 'function') {
                            result.then(finish, function () { finish(''); });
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
        requestToken();
    }, true);
})(window, document);
