document.addEventListener('DOMContentLoaded', function () {
	'use strict';

	if (typeof window.LGREWpLoginRecaptcha === 'undefined') {
		return;
	}

	var config  = window.LGREWpLoginRecaptcha || {};
	var siteKey = (typeof config.siteKey === 'string') ? config.siteKey : '';

	if (!siteKey) {
		return;
	}

	var loginForm = document.getElementById('loginform');
	if (!loginForm) {
		return;
	}

	// Only run on the primary login form (with username and password fields).
	var hasUserField = !!(
		loginForm.querySelector('input[name="log"]') ||
		loginForm.querySelector('#user_login')
	);
	var hasPassField = !!(
		loginForm.querySelector('input[name="pwd"]') ||
		loginForm.querySelector('#user_pass')
	);

	if (!hasUserField || !hasPassField) {
		// This is likely a secondary form (2FA, confirmation, etc.) – skip reCAPTCHA.
		return;
	}

	// Prevent duplicate widget.
	if (loginForm.querySelector('.g-recaptcha') || loginForm.querySelector('textarea[name="g-recaptcha-response"]')) {
		return;
	}

	// Hidden status field used by backend to distinguish widget errors.
	var statusInput = loginForm.querySelector('input[name="lgre_recaptcha_status"]');
	if (!statusInput) {
		statusInput = document.createElement('input');
		statusInput.type = 'hidden';
		statusInput.name = 'lgre_recaptcha_status';
		statusInput.value = '';
		loginForm.appendChild(statusInput);
	}

	// Wrapper element (layout handled via CSS).
	var wrapper = document.createElement('div');
	wrapper.className = 'lgre-wp-login-recaptcha-wrapper';

	var captchaContainer = document.createElement('div');
	captchaContainer.className = 'g-recaptcha';
	captchaContainer.setAttribute('data-sitekey', siteKey);

	wrapper.appendChild(captchaContainer);

	// Insert before submit row; fallback append.
	var submitRow = loginForm.querySelector('p.submit');
	if (submitRow && submitRow.parentNode) {
		submitRow.parentNode.insertBefore(wrapper, submitRow);
	} else {
		loginForm.appendChild(wrapper);
	}

	function setStatus(value) {
		if (statusInput) {
			statusInput.value = value;
		}
	}

	function detectWidgetError() {
		if (!captchaContainer) {
			return;
		}

		var errorNode = captchaContainer.querySelector(
			'.rc-anchor-error-msg, .rc-anchor-error-msg-container'
		);

		if (errorNode) {
			var text = errorNode.innerText || errorNode.textContent || '';
			if (typeof text === 'string' && text.trim() !== '') {
				setStatus('widget_error');
			}
		}
	}

	function setupErrorObserver() {
		if (!captchaContainer) {
			return;
		}

		if (typeof window.MutationObserver !== 'function') {
			setTimeout(detectWidgetError, 1500);
			return;
		}

		var observer;
		try {
			observer = new MutationObserver(function () {
				detectWidgetError();
			});
		} catch (e) {
			setTimeout(detectWidgetError, 1500);
			return;
		}

		try {
			observer.observe(captchaContainer, {
				childList: true,
				subtree: true,
				characterData: true
			});
		} catch (e2) {
			setTimeout(detectWidgetError, 1500);
			return;
		}

		setTimeout(detectWidgetError, 500);
	}

	window.lgreRecaptchaOnSuccess = function () {
		setStatus('ok');
	};

	window.lgreRecaptchaOnError = function () {
		setStatus('widget_error');
	};

	function hasGrecaptcha() {
		return (
			typeof window.grecaptcha !== 'undefined' &&
			window.grecaptcha &&
			typeof window.grecaptcha.render === 'function'
		);
	}

	function renderWidget() {
		if (!hasGrecaptcha()) {
			return false;
		}

		try {
			window.grecaptcha.render(captchaContainer, {
				sitekey: siteKey,
				callback: window.lgreRecaptchaOnSuccess,
				'error-callback': window.lgreRecaptchaOnError
			});
		} catch (e) {
			setStatus('widget_error');
			return true; // API exists, but render failed.
		}

		setupErrorObserver();
		return true;
	}

	// Render now; if API appears a moment later, retry briefly (covers edge timing cases).
	var rendered = renderWidget();
	if (!rendered) {
		var tries = 0;
		var timer = window.setInterval(function () {
			tries++;
			if (renderWidget() || tries >= 30) {
				window.clearInterval(timer);
				if (tries >= 30 && !hasGrecaptcha()) {
					// API never became available.
					setStatus('widget_error');
				}
			}
		}, 100);
	}
});
