/* global LGRElementorFormsRecaptcha, grecaptcha */
(function (window, document) {
	'use strict';

	var settings = window.LGRElementorFormsRecaptcha || {};
	var siteKey  = (typeof settings.siteKey === 'string') ? settings.siteKey : '';

	// Prefer WeakSet, fallback to array.
	var renderedForms = (typeof window.WeakSet === 'function') ? new window.WeakSet() : [];

	// Marker to reliably detect our injected widget in DOM.
	var WRAPPER_ATTR = 'data-lgre-recaptcha';
	var WRAPPER_ATTR_VALUE = '1';

	// Ensure we do not attach multiple grecaptcha.ready callbacks unnecessarily.
	var readyHooked = false;

	// (Optional) Wait/poll if grecaptcha appears after our events.
	var apiWaitTimer = null;

	function hasRendered(form) {
		if (!form) {
			return true;
		}

		if (renderedForms && typeof renderedForms.has === 'function') {
			return renderedForms.has(form);
		}

		return renderedForms.indexOf(form) !== -1;
	}

	function markRendered(form) {
		if (!form) {
			return;
		}

		if (renderedForms && typeof renderedForms.add === 'function') {
			renderedForms.add(form);
			return;
		}

		renderedForms.push(form);
	}

	function hasOurWidgetAlready(form) {
		if (!form || typeof form.querySelector !== 'function') {
			return true;
		}
		return !!form.querySelector('[' + WRAPPER_ATTR + '="' + WRAPPER_ATTR_VALUE + '"]');
	}

	/**
	 * Render reCAPTCHA widget for a single Elementor form.
	 *
	 * @param {HTMLFormElement} form Form element.
	 */
	function renderRecaptchaForForm(form) {
		if (!form || !window.grecaptcha || !siteKey) {
			return;
		}

		// Avoid rendering twice on the same form node.
		if (hasRendered(form)) {
			return;
		}

		// DOM-level guard: if we already injected our wrapper, do nothing.
		if (hasOurWidgetAlready(form)) {
			markRendered(form);
			return;
		}

		// If some other plugin already injected a widget, do not add another one.
		// (We check both common patterns.)
		if (form.querySelector('.g-recaptcha') || form.querySelector('textarea[name="g-recaptcha-response"]')) {
			markRendered(form);
			return;
		}

		var wrapper = document.createElement('div');
		wrapper.className = 'lgre-recaptcha-wrapper';
		wrapper.setAttribute('tabindex', '-1');
		wrapper.setAttribute(WRAPPER_ATTR, WRAPPER_ATTR_VALUE);

		// Insert before submit button when possible.
		var submit =
			form.querySelector('.elementor-field-type-submit') ||
			form.querySelector('button[type="submit"]') ||
			form.lastElementChild;

		if (submit && submit.parentNode) {
			submit.parentNode.insertBefore(wrapper, submit);
		} else {
			form.appendChild(wrapper);
		}

		try {
			window.grecaptcha.render(wrapper, { sitekey: siteKey });
			markRendered(form);
		} catch (e) {
			// If render fails (e.g. key/domain mismatch), remove wrapper so we don't leave junk.
			if (wrapper && wrapper.parentNode) {
				wrapper.parentNode.removeChild(wrapper);
			}
		}
	}

	function pushUniqueForm(list, form) {
		if (!form) {
			return;
		}
		for (var i = 0; i < list.length; i++) {
			if (list[i] === form) {
				return;
			}
		}
		list.push(form);
	}

	/**
	 * Scan the document for Elementor forms and inject reCAPTCHA.
	 * Must-have: support root being a <form>.
	 */
	function renderRecaptchaForAllForms(root) {
		if (!window.grecaptcha || !siteKey) {
			return;
		}

		var scope = (root && root.nodeType === 1) ? root : document;
		var forms = [];

		// Must-have: root can be the form itself (MutationObserver often passes a <form> node).
		// We keep the same "Elementor widget form" scope by requiring .elementor-form and closest widget.
		if (scope.tagName && String(scope.tagName).toLowerCase() === 'form') {
			if (
				scope.classList &&
				scope.classList.contains('elementor-form') &&
				(!scope.closest || scope.closest('.elementor-widget-form'))
			) {
				pushUniqueForm(forms, scope);
			}
		} else if (scope.matches) {
			// In case a non-form node matches (rare), still support it.
			if (scope.matches('.elementor-widget-form form.elementor-form')) {
				pushUniqueForm(forms, scope);
			}
		}

		// Query descendants as before.
		if (scope.querySelectorAll) {
			var nodeList = scope.querySelectorAll('.elementor-widget-form form.elementor-form');
			if (nodeList && nodeList.length) {
				Array.prototype.forEach.call(nodeList, function (f) {
					pushUniqueForm(forms, f);
				});
			}
		}

		if (!forms.length) {
			return;
		}

		Array.prototype.forEach.call(forms, function (form) {
			renderRecaptchaForForm(form);
		});
	}

	function startApiWait() {
		if (apiWaitTimer) {
			return;
		}

		var tries = 0;
		apiWaitTimer = window.setInterval(function () {
			tries++;

			if (window.grecaptcha && typeof window.grecaptcha.ready === 'function') {
				window.clearInterval(apiWaitTimer);
				apiWaitTimer = null;

				// Now API is ready; run normal init path.
				initRecaptcha(document);
				return;
			}

			if (tries > 50) { // ~5s
				window.clearInterval(apiWaitTimer);
				apiWaitTimer = null;
			}
		}, 100);
	}

	/**
	 * Initialize rendering using grecaptcha.ready().
	 */
	function initRecaptcha(root) {
		if (!siteKey) {
			return;
		}

		// Optional: if API is not ready yet, wait for it (prevents "dead-end").
		if (!window.grecaptcha || typeof window.grecaptcha.ready !== 'function') {
			startApiWait();
			return;
		}

		// Hook ready only once; subsequent calls just render (already ready will run immediately).
		if (!readyHooked) {
			readyHooked = true;
			window.grecaptcha.ready(function () {
				renderRecaptchaForAllForms(document);
			});
		}

		// Render within the provided root (if any).
		renderRecaptchaForAllForms(root || document);
	}

	// DOM ready.
	document.addEventListener('DOMContentLoaded', function () {
		initRecaptcha(document);
	});

	// Fallback – in case DOMContentLoaded fired before API was ready.
	window.addEventListener('load', function () {
		initRecaptcha(document);
	});

	// Handle Elementor popup show.
	document.addEventListener('elementor/popup/show', function () {
		initRecaptcha(document);
	});

	// Catch dynamically injected forms anywhere (Elementor, AJAX, popups, etc.).
	// Lightweight observer: only reacts to added nodes.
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

					// If a form subtree was added, render within that subtree.
					if (
						(node.matches && node.matches('.elementor-widget-form, form.elementor-form')) ||
						(node.querySelector && node.querySelector('.elementor-widget-form form.elementor-form'))
					) {
						initRecaptcha(node);
					}
				}
			}
		});

		observer.observe(document.documentElement || document.body, { childList: true, subtree: true });
	}
})(window, document);
