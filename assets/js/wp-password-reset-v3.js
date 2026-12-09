(function (init) {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})(function () {
    'use strict';

    if (typeof window.LGREWpPasswordResetRecaptchaV3 === 'undefined') {
        return;
    }

    var config = window.LGREWpPasswordResetRecaptchaV3 || {};
    var siteKey = (typeof config.siteKey === 'string') ? config.siteKey : '';
    var action = (typeof config.action === 'string') ? config.action : 'wp_password_reset';
    var form = document.getElementById('lostpasswordform');

    if (!siteKey || !form) {
        return;
    }

    var submitButton = form.querySelector('#wp-submit') ||
        form.querySelector('button[type="submit"]') ||
        form.querySelector('input[type="submit"]');
    var tokenInput = form.querySelector('input[name="lgre_password_reset_recaptcha_token"]');
    var statusInput = form.querySelector('input[name="lgre_password_reset_recaptcha_status"]');

    if (!tokenInput || !statusInput) {
        return;
    }

    var isSubmitting = false;
    var pending = false;

    function setToken(value) {
        tokenInput.value = (typeof value === 'string') ? value : '';
    }

    function setStatus(value) {
        statusInput.value = (typeof value === 'string') ? value : '';
    }

    function hasGrecaptchaExecute() {
        return (
            typeof window.grecaptcha !== 'undefined' &&
            window.grecaptcha &&
            typeof window.grecaptcha.ready === 'function' &&
            typeof window.grecaptcha.execute === 'function'
        );
    }

    function submitForm() {
        isSubmitting = true;
        try {
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(submitButton || undefined);
            } else if (typeof form.submit === 'function') {
                form.submit();
            }
        } finally {
            isSubmitting = false;
            pending = false;
        }
    }

    function onSubmit(event) {
        if (isSubmitting) {
            isSubmitting = false;
            return;
        }

        event.preventDefault();
        event.stopPropagation();

        if (pending || (submitButton && submitButton.disabled)) {
            return;
        }

        pending = true;
        setToken('');
        setStatus('');

        var completed = false;
        var apiTimer = null;
        var timer = window.setTimeout(function () {
            complete('');
        }, 10000);

        function complete(token) {
            if (completed) {
                return;
            }

            completed = true;
            window.clearTimeout(timer);
            window.clearTimeout(apiTimer);

            var valid = typeof token === 'string' && token.trim() !== '';
            setToken(valid ? token : '');
            setStatus(valid ? 'ok' : 'widget_error');
            submitForm();
        }

        function requestToken() {
            if (completed) {
                return;
            }
            if (!hasGrecaptchaExecute()) {
                apiTimer = window.setTimeout(requestToken, 100);
                return;
            }
            try {
                window.grecaptcha.ready(function () {
                    if (completed) {
                        return;
                    }

                    try {
                        var request = window.grecaptcha.execute(siteKey, { action: action });
                        if (!request || typeof request.then !== 'function') {
                            complete('');
                            return;
                        }
                        request.then(complete, function () {
                            complete('');
                        });
                } catch (e) {
                    complete('');
                }
            });
            } catch (e) {
                complete('');
            }
        }
        requestToken();
    }

    form.addEventListener('submit', onSubmit, true);
});
