(function (init) {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})(function () {
    'use strict';

    if (typeof window.LGREWpPasswordResetRecaptcha === 'undefined') {
        return;
    }

    var config = window.LGREWpPasswordResetRecaptcha || {};
    var siteKey = (typeof config.siteKey === 'string') ? config.siteKey : '';
    var form = document.getElementById('lostpasswordform');
    var container = document.getElementById('lgre-password-reset-recaptcha');

    if (!siteKey || !form || !container) {
        return;
    }

    var tokenInput = form.querySelector('input[name="lgre_password_reset_recaptcha_token"]');
    var statusInput = form.querySelector('input[name="lgre_password_reset_recaptcha_status"]');

    if (!tokenInput || !statusInput) {
        return;
    }

    function setToken(value) {
        tokenInput.value = (typeof value === 'string') ? value : '';
    }

    function setStatus(value) {
        statusInput.value = (typeof value === 'string') ? value : '';
    }

    function hasGrecaptcha() {
        return (
            typeof window.grecaptcha !== 'undefined' &&
            window.grecaptcha &&
            typeof window.grecaptcha.render === 'function'
        );
    }

    function detectWidgetError() {
        var errorNode = container.querySelector('.rc-anchor-error-msg, .rc-anchor-error-msg-container');
        if (!errorNode) {
            return;
        }

        var text = errorNode.innerText || errorNode.textContent || '';
        if (typeof text === 'string' && text.trim() !== '') {
            setToken('');
            setStatus('widget_error');
        }
    }

    function setupErrorObserver() {
        if (typeof window.MutationObserver !== 'function') {
            window.setTimeout(detectWidgetError, 1500);
            return;
        }

        var observer;
        try {
            observer = new MutationObserver(detectWidgetError);
            observer.observe(container, {
                childList: true,
                subtree: true,
                characterData: true
            });
        } catch (e) {
            window.setTimeout(detectWidgetError, 1500);
            return;
        }

        window.setTimeout(detectWidgetError, 500);
    }

    var renderAttempted = false;
    var timer = null;
    var deadline = null;

    function renderWidget() {
        if (!hasGrecaptcha()) {
            return false;
        }

        renderAttempted = true;
        try {
            window.grecaptcha.render(container, {
                sitekey: siteKey,
                callback: function (token) {
                    setToken(token);
                    setStatus('ok');
                },
                'expired-callback': function () {
                    setToken('');
                    setStatus('expired');
                },
                'error-callback': function () {
                    setToken('');
                    setStatus('widget_error');
                }
            });
        } catch (e) {
            setToken('');
            setStatus('widget_error');
            return true;
        }

        setupErrorObserver();
        return true;
    }

    function stopWaiting() {
        window.clearTimeout(deadline);
        window.clearInterval(timer);
        deadline = null;
        timer = null;
    }

    function startWaiting() {
        if (renderAttempted || timer !== null) {
            return;
        }
        if (renderWidget()) {
            return;
        }
        setStatus('');
        deadline = window.setTimeout(function () {
            stopWaiting();
            setToken('');
            setStatus('widget_error');
        }, 10000);
        timer = window.setInterval(function () {
            if (renderWidget()) {
                stopWaiting();
            }
        }, 100);
    }

    form.addEventListener('submit', function (event) {
        if (!renderAttempted) {
            event.preventDefault();
            startWaiting();
        }
    }, true);
    startWaiting();
});
