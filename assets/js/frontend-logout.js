(function (init) {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})(function () {
    'use strict';

    if (typeof window.LGRElementorLogoutRedirect === 'undefined') {
        return;
    }

    var config = window.LGRElementorLogoutRedirect || {};
    var logoutRedirect = (typeof config.logoutRedirect === 'string') ? config.logoutRedirect : '';

    if (!logoutRedirect) {
        return;
    }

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

    function isLogoutLink(link) {
        if (!link || !link.href) {
            return false;
        }

        if (typeof window.URL === 'function') {
            try {
                return new URL(link.href, window.location.origin).searchParams.get('action') === 'logout';
            } catch (e) {
            }
        }

        return link.href.indexOf('action=logout') !== -1;
    }

    function resolveLogoutUrl(link) {
        if (typeof window.URL === 'function') {
            try {
                var url = new URL(link.href, window.location.origin);
                var currentRedirect = url.searchParams.get('redirect_to');
                var shouldOverride = false;

                if (!currentRedirect) {
                    shouldOverride = true;
                } else {
                    try {
                        var currentUrl = new URL(window.location.href, window.location.origin);
                        var redirectUrl = new URL(currentRedirect, window.location.origin);
                        var currentPath = (currentUrl.origin + currentUrl.pathname).replace(/\/$/, '');
                        var redirectPath = (redirectUrl.origin + redirectUrl.pathname).replace(/\/$/, '');

                        if (currentPath === redirectPath) {
                            shouldOverride = true;
                        }
                    } catch (e) {
                    }
                }

                if (shouldOverride) {
                    url.searchParams.set('redirect_to', logoutRedirect);
                }

                return url.toString();
            } catch (e) {
            }
        }

        if (link.href.indexOf('redirect_to') === -1) {
            var separator = link.href.indexOf('?') === -1 ? '?' : '&';
            return link.href + separator + 'redirect_to=' + encodeURIComponent(logoutRedirect);
        }

        return link.href;
    }

    function navigateInCurrentWindow(url) {
        if (window.location && typeof window.location.assign === 'function') {
            window.location.assign(url);
            return;
        }

        window.location.href = url;
    }

    function setupLogoutLinks() {
        var logoutLinks = document.querySelectorAll('.elementor-widget-login a');

        forEachNodeList(logoutLinks, function (link) {
            if (!isLogoutLink(link) || link.getAttribute('data-lgre-logout-ready') === '1') {
                return;
            }

            link.setAttribute('data-lgre-logout-ready', '1');
            link.setAttribute('target', '_self');

            link.addEventListener(
                'click',
                function (event) {
                    event.preventDefault();
                    event.stopImmediatePropagation();
                    link.setAttribute('target', '_self');
                    navigateInCurrentWindow(resolveLogoutUrl(link));
                },
                true
            );
        });
    }

    setupLogoutLinks();

    if (typeof window.MutationObserver === 'function') {
        var observer = new window.MutationObserver(function (mutations) {
            for (var i = 0; i < mutations.length; i++) {
                var mutation = mutations[i];

                if (!mutation.addedNodes || !mutation.addedNodes.length) {
                    continue;
                }

                for (var j = 0; j < mutation.addedNodes.length; j++) {
                    var node = mutation.addedNodes[j];

                    if (!node || node.nodeType !== 1) {
                        continue;
                    }

                    if (
                        (node.matches && node.matches('.elementor-widget-login')) ||
                        (node.querySelector && node.querySelector('.elementor-widget-login'))
                    ) {
                        setupLogoutLinks();
                        break;
                    }
                }
            }
        });

        observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
    }
});
