(function (window, document) {
    'use strict';

    var config = window.LGRERecaptchaIPPolicyConfig || {};
    var promise = null;
    var resolved = false;
    var required = true;
    var pendingForms = new WeakMap();

    function isAvailable(form) {
        if (form.isConnected === false) {
            return false;
        }
        var popup = form.closest('[id^="elementor-popup-modal-"]');
        return !popup || popup.getClientRects().length > 0;
    }

    function isOwnV2Form(form) {
        if (form.querySelector && form.querySelector(
            '[data-lgre-wc-login="1"], [data-lgre-wc-registration="1"], ' +
            '[data-lgre-wc-password-reset="1"], [data-lgre-wp-comment="1"], ' +
            '[data-lgre-native-login="1"]'
        )) {
            return !!(
                (form.querySelector('[data-lgre-wc-login="1"]') && window.LGREWooLoginRecaptcha && window.LGREWooLoginRecaptcha.type === 'v2') ||
                (form.querySelector('[data-lgre-wc-registration="1"]') && window.LGREWooRegistrationRecaptcha && window.LGREWooRegistrationRecaptcha.type === 'v2') ||
                (form.querySelector('[data-lgre-wc-password-reset="1"]') && window.LGREWooPasswordResetRecaptcha && window.LGREWooPasswordResetRecaptcha.type === 'v2') ||
                (form.querySelector('[data-lgre-wp-comment="1"]') && window.LGREWPCommentsRecaptcha && window.LGREWPCommentsRecaptcha.type === 'v2') ||
                (form.querySelector('[data-lgre-native-login="1"]') && window.LGRENativeLoginRecaptcha && window.LGRENativeLoginRecaptcha.type === 'v2')
            );
        }
        if (form.matches('form[data-element_type="e-form"]')) {
            return !!(window.LGREAtomicForms && window.LGREAtomicForms.siteKey && window.LGREAtomicForms.type !== 'v3');
        }
        if (form.matches('.elementor-widget-login form, form.elementor-login')) {
            return !!(window.LGRElementorRecaptcha && window.LGRElementorRecaptcha.siteKey);
        }
        return !!(window.LGRElementorFormsRecaptcha && window.LGRElementorFormsRecaptcha.siteKey);
    }

    function resumeSubmission(form, pending) {
        if (pendingForms.get(form) !== pending) {
            return;
        }
        pendingForms.delete(form);
        if (!isAvailable(form)) {
            return;
        }

        var submitter = pending.submitter;
        var usableSubmitter = !!(submitter && submitter.form === form && !submitter.disabled);
        if (typeof form.requestSubmit === 'function') {
            if (usableSubmitter) {
                form.requestSubmit(submitter);
            } else {
                form.requestSubmit();
            }
            return;
        }

        // Never call form.submit(): it bypasses validation and Elementor's AJAX handler.
        if (!usableSubmitter && typeof form.querySelector === 'function') {
            submitter = form.querySelector('button[type="submit"], input[type="submit"]');
            usableSubmitter = !!(submitter && !submitter.disabled);
        }
        if (usableSubmitter && typeof submitter.click === 'function') {
            submitter.click();
        }
    }

    function notifyRecaptchaSolved(form, token) {
        var pending = pendingForms.get(form);
        if (!pending || typeof token !== 'string' || token === '') {
            return;
        }
        pending.solved = true;
        if (resolved && required && pending.waitingForCaptcha) {
            // Let Google's callback finish updating the response field first.
            Promise.resolve().then(function () {
                resumeSubmission(form, pending);
            });
        }
    }

    function getRequired() {
        if (promise) {
            return promise;
        }

        if (config.whitelistEmpty === true && typeof config.required === 'boolean') {
            // No exempt IPs: the server already gave the answer for every visitor.
            required = config.required;
            resolved = true;
            promise = Promise.resolve(config.required);
            return promise;
        }

        if (!config.ajaxUrl || typeof window.fetch !== 'function') {
            resolved = true;
            promise = Promise.resolve(true);
            return promise;
        }

        var controller = typeof window.AbortController === 'function' ? new window.AbortController() : null;
        promise = new Promise(function (resolve) {
            var completed = false;
            var timeout = window.setTimeout(function () {
                if (controller) {
                    controller.abort();
                }
                finish(true);
            }, 7000);

            function finish(value) {
                if (completed) {
                    return;
                }
                completed = true;
                window.clearTimeout(timeout);
                required = value;
                resolved = true;
                resolve(value);
            }

            Promise.resolve().then(function () {
                return window.fetch(config.ajaxUrl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    cache: 'no-store',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
                    body: 'action=lgre_recaptcha_ip_policy',
                    signal: controller ? controller.signal : undefined
                });
            }).then(function (response) {
                if (!response.ok) {
                    throw new Error('Policy request failed');
                }
                return response.json();
            }).then(function (result) {
                if (!result || result.success !== true || !result.data || typeof result.data.required !== 'boolean') {
                    throw new Error('Invalid policy response');
                }
                finish(result.data.required);
            }).catch(function () {
                // A failed check must never disable server-required CAPTCHA.
                finish(true);
            });
        });

        return promise;
    }

    document.addEventListener('submit', function (event) {
        var form = event.target;
        if (!form || typeof form.matches !== 'function') {
            return;
        }
        if (resolved) {
            pendingForms.delete(form);
            return;
        }
        var isForm = form.matches('.elementor-widget-form form.elementor-form, form[data-element_type="e-form"]');
        var isLogin = form.matches('.elementor-widget-login form, form.elementor-login');
        var isStandardForm = typeof form.querySelector === 'function' && !!form.querySelector(
            '[data-lgre-wc-login="1"], [data-lgre-wc-registration="1"], ' +
            '[data-lgre-wc-password-reset="1"], [data-lgre-wp-comment="1"], ' +
            '[data-lgre-native-login="1"]'
        );
        if (!isStandardForm && (!isForm || config.formsEnabled === false) && (!isLogin || config.loginEnabled === false)) {
            return;
        }
        // Native Elementor CAPTCHA widgets are validated by Elementor itself.
        if (typeof form.querySelector === 'function' && form.querySelector(
            '.elementor-field-type-recaptcha, .elementor-field-type-recaptcha_v3, ' +
            '[data-e-type="e-form-recaptcha-score"], [data-field-type="recaptcha"], [data-field-type="recaptcha_v3"]'
        )) {
            return;
        }
        event.preventDefault();
        event.stopImmediatePropagation();
        if (pendingForms.has(form)) {
            return;
        }

        var pending = { submitter: event.submitter || null, solved: false, waitingForCaptcha: false };
        pendingForms.set(form, pending);
        getRequired().then(function (captchaRequired) {
            if (pendingForms.get(form) !== pending) {
                return;
            }
            if (!isAvailable(form)) {
                pendingForms.delete(form);
                return;
            }
            var responseInput = form.querySelector('input[name="lgre_form_recaptcha_token"]');
            if (responseInput && responseInput.value) {
                pending.solved = true;
            }
            if (captchaRequired && isOwnV2Form(form) && !pending.solved) {
                pending.waitingForCaptcha = true;
                return;
            }
            resumeSubmission(form, pending);
        });
    }, true);

    document.addEventListener('reset', function (event) {
        pendingForms.delete(event.target);
    }, true);

    if (typeof window.jQuery === 'function') {
        window.jQuery(document).on('elementor/popup/hide', function (event, popupId) {
            var popup = document.getElementById('elementor-popup-modal-' + popupId);
            if (popup) {
                Array.prototype.forEach.call(popup.querySelectorAll('form'), function (form) {
                    pendingForms.delete(form);
                });
            }
        });
    }

    window.LGRERecaptchaIPPolicy = {
        getRequired: getRequired,
        isResolved: function () { return resolved; },
        isRequired: function () { return required; },
        notifyRecaptchaSolved: notifyRecaptchaSolved
    };
})(window, document);
