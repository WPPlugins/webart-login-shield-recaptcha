(function (init) {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})(function () {
    'use strict';

    if (typeof window.LGREWpLoginRecaptchaV3 === 'undefined') {
        return;
    }

    var config = window.LGREWpLoginRecaptchaV3 || {};
    var siteKey = (typeof config.siteKey === 'string') ? config.siteKey : '';
    var action = (typeof config.action === 'string') ? config.action : 'wp_login';

    if (!siteKey) {
        return;
    }

    var loginForm = document.getElementById('loginform');
    if (!loginForm) {
        return;
    }

    var hasUserField = !!(
        loginForm.querySelector('input[name="log"]') ||
        loginForm.querySelector('#user_login')
    );
    var hasPassField = !!(
        loginForm.querySelector('input[name="pwd"]') ||
        loginForm.querySelector('#user_pass')
    );

    if (!hasUserField || !hasPassField) {
        return;
    }

    var submitButton = loginForm.querySelector('#wp-submit') ||
        loginForm.querySelector('button[type="submit"]') ||
        loginForm.querySelector('input[type="submit"]');

    var tokenInput = loginForm.querySelector('input[name="g-recaptcha-response"]');
    if (!tokenInput) {
        tokenInput = document.createElement('input');
        tokenInput.type = 'hidden';
        tokenInput.name = 'g-recaptcha-response';
        tokenInput.value = '';
        loginForm.appendChild(tokenInput);
    }

    var statusInput = loginForm.querySelector('input[name="lgre_recaptcha_status"]');
    if (!statusInput) {
        statusInput = document.createElement('input');
        statusInput.type = 'hidden';
        statusInput.name = 'lgre_recaptcha_status';
        statusInput.value = '';
        loginForm.appendChild(statusInput);
    }

    var isSubmitting = false;
    var pending = false;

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
            if (typeof loginForm.requestSubmit === 'function') {
                loginForm.requestSubmit(submitButton || undefined);
            } else if (typeof loginForm.submit === 'function') {
                loginForm.submit();
            }
        } finally {
            // Browser validation can prevent the nested submit event.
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
        var timer = window.setTimeout(function () { complete(''); }, 10000);
        function complete(token) {
            if (completed) {
                return;
            }
            completed = true;
            window.clearTimeout(timer);
            var valid = typeof token === 'string' && token.trim() !== '';
            setToken(valid ? token : '');
            setStatus(valid ? 'ok' : 'widget_error');
            submitForm();
        }
        if (!hasGrecaptchaExecute()) {
            complete('');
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
                    request.then(complete, function () { complete(''); });
                } catch (e) {
                    complete('');
                }
            });
        } catch (e) {
            complete('');
        }
    }

    loginForm.addEventListener('submit', onSubmit, true);
});
