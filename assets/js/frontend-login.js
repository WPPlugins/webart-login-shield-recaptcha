document.addEventListener('DOMContentLoaded', function () {
    'use strict';

    if (typeof window.LGRElementorRecaptcha === 'undefined') {
        return;
    }

    var config         = window.LGRElementorRecaptcha || {};
    var siteKey        = config.siteKey || '';
    var logoutRedirect = config.logoutRedirect || '';
    // Retrieve alignment setting (default to 'left' if missing)
    var alignment      = config.alignment || 'left';

    function forEachNodeList(nodeList, callback) {
        if (!nodeList || !nodeList.length) {
            return;
        }

        if (typeof nodeList.forEach === 'function') {
            nodeList.forEach(callback);
            return;
        }

        for (var i = 0; i < nodeList.length; i++) {
            callback(nodeList[i], i);
        }
    }

    function hasGrecaptcha() {
        return (
            typeof window.grecaptcha !== 'undefined' &&
            window.grecaptcha &&
            typeof window.grecaptcha.render === 'function'
        );
    }

    /**
     * Render reCAPTCHA for Elementor Login widgets when the API is ready.
     *
     * IMPORTANT:
     * If Google API is not loaded (e.g. IP allowlisted), do NOT inject:
     * - no wrapper,
     * - no expected flag,
     * otherwise backend may block the login due to missing token.
     */
    window.lgreRenderReCaptcha = function () {
        if (!siteKey) {
            return;
        }

        // Critical guard: no API → no injection.
        if (!hasGrecaptcha()) {
            return;
        }

        // Always query fresh (Elementor can add widgets dynamically).
        var loginWidgets = document.querySelectorAll('.elementor-widget-login');
        if (!loginWidgets || !loginWidgets.length) {
            return;
        }

        forEachNodeList(loginWidgets, function (widget) {
            var form = widget ? widget.querySelector('form') : null;
            if (!form) {
                return;
            }

            // Avoid duplicating reCAPTCHA (our marker).
            if (form.querySelector('.lgre-recaptcha-wrapper')) {
                return;
            }

            // Avoid duplicating reCAPTCHA (generic marker).
            if (form.querySelector('.g-recaptcha') || form.querySelector('textarea[name="g-recaptcha-response"]')) {
                return;
            }

            // Hidden flag - backend knows that this form is expected to have reCAPTCHA.
            var flag = form.querySelector('input[name="lgre_recaptcha_expected"]');
            if (!flag) {
                flag       = document.createElement('input');
                flag.type  = 'hidden';
                flag.name  = 'lgre_recaptcha_expected';
                flag.value = '1';
                form.appendChild(flag);
            }

            // Wrapper (layout/width handled via CSS).
            var wrapper = document.createElement('div');
            // Add alignment class based on settings
            wrapper.className = 'lgre-recaptcha-wrapper lgre-align-' + alignment;

            var captchaContainer = document.createElement('div');
            captchaContainer.className = 'g-recaptcha';
            captchaContainer.setAttribute('data-sitekey', siteKey);

            wrapper.appendChild(captchaContainer);

            // Insert before the submit button when possible, otherwise append.
            var submitButton = form.querySelector('.elementor-field-group > button, button[type="submit"]');
            if (submitButton && submitButton.parentNode) {
                submitButton.parentNode.insertBefore(wrapper, submitButton);
            } else {
                form.appendChild(wrapper);
            }

            // Render.
            try {
                window.grecaptcha.render(captchaContainer, { sitekey: siteKey });
            } catch (e) {
                // Cleanup on render failure so we don't leave broken UI.
                if (wrapper && wrapper.parentNode) {
                    wrapper.parentNode.removeChild(wrapper);
                }
                if (flag && flag.parentNode) {
                    flag.parentNode.removeChild(flag);
                }
            }
        });
    };

    // If API is already loaded → render now; else register onload callback.
    if (hasGrecaptcha()) {
        window.lgreRenderReCaptcha();
    } else {
        window.lgreRecaptchaOnLoadFrontend = window.lgreRenderReCaptcha;
    }

    // Logout handling for Elementor Login – same tab + optional redirect.
    var logoutLinks = document.querySelectorAll('.elementor-widget-login a');

    forEachNodeList(logoutLinks, function (link) {
        if (!link || !link.href) {
            return;
        }

        if (link.href.indexOf('action=logout') === -1) {
            return;
        }

        link.addEventListener(
            'click',
            function (event) {
                if (!logoutRedirect) {
                    return;
                }

                event.preventDefault();

                if (typeof window.URL === 'function') {
                    try {
                        // Fix: Add origin to handle relative URLs safely in the href parsing
                        var url = new URL(link.href, window.location.origin);
                        var currentRedirect = url.searchParams.get('redirect_to');
                        
                        var shouldOverride = false;

                        if (!currentRedirect) {
                             // Case A: No redirect param found -> Use plugin.
                             shouldOverride = true;
                        } else {
                             // Case B: Redirect param exists. Check if it points to current page (default WP behavior).
                             // We use URL objects to resolve relative paths (like "/test/") to absolute ones before comparing.
                             try {
                                 var u1 = new URL(window.location.href, window.location.origin);
                                 var u2 = new URL(currentRedirect, window.location.origin); // Resolves currentRedirect relative to origin
                                 
                                 // Compare origin + pathname (ignoring query strings/hashes and trailing slashes)
                                 var path1 = (u1.origin + u1.pathname).replace(/\/$/, '');
                                 var path2 = (u2.origin + u2.pathname).replace(/\/$/, '');

                                 if (path1 === path2) {
                                     shouldOverride = true;
                                 }
                             } catch (e) {
                                 // If parsing fails, we assume it's a custom redirect and do NOT override.
                             }
                        }

                        if (shouldOverride) {
                            url.searchParams.set('redirect_to', logoutRedirect);
                        }
                        
                        window.location.href = url.toString();
                        return;
                    } catch (err) {
                        // Fall through.
                    }
                }

                // Fallback for older browsers
                if (link.href.indexOf('redirect_to') === -1) {
                    var separator = link.href.indexOf('?') === -1 ? '?' : '&';
                    window.location.href = link.href + separator + 'redirect_to=' + encodeURIComponent(logoutRedirect);
                } else {
                    window.location.href = link.href;
                }
            },
            true
        );
    });

    // Catch dynamically injected Elementor Login widgets (popups, AJAX, etc.).
    if (typeof window.MutationObserver === 'function') {
        var observer = new window.MutationObserver(function (mutations) {
            for (var i = 0; i < mutations.length; i++) {
                var m = mutations[i];
                if (!m.addedNodes || !m.addedNodes.length) {
                    continue;
                }

                for (var j = 0; j < m.addedNodes.length; j++) {
                    var node = m.addedNodes[j];
                    if (!node || node.nodeType !== 1) {
                        continue;
                    }

                    if (
                        (node.matches && node.matches('.elementor-widget-login')) ||
                        (node.querySelector && node.querySelector('.elementor-widget-login'))
                    ) {
                        // If API is ready, render for new widgets.
                        if (hasGrecaptcha()) {
                            window.lgreRenderReCaptcha();
                        }
                    }
                }
            }
        });

        observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
    }
});