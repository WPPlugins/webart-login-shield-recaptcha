document.addEventListener('DOMContentLoaded', function () {
	'use strict';

	function initLoginProtectLockout() {
		var cfg = window.LGRELoginProtectLockout || {};
		var lockoutUntil = 0;
		var serverNow = 0;

		if (cfg && typeof cfg.lockoutUntil !== 'undefined') {
			lockoutUntil = parseInt(cfg.lockoutUntil, 10) || 0;
		}
		if (cfg && typeof cfg.serverNow !== 'undefined') {
			serverNow = parseInt(cfg.serverNow, 10) || 0;
		}

		var countdownNode = document.getElementById('lgre-login-protect-countdown');
		if ((!lockoutUntil || !serverNow) && countdownNode) {
			var dataUntil = countdownNode.getAttribute('data-lockout-until');
			var dataNow = countdownNode.getAttribute('data-server-now');

			lockoutUntil = parseInt(dataUntil, 10) || 0;
			serverNow = parseInt(dataNow, 10) || 0;
		}

		if (!lockoutUntil || !serverNow || !countdownNode) {
			return;
		}

		var loginForm = document.getElementById('loginform');
		if (!loginForm) {
			return;
		}

		var submitButton = loginForm.querySelector('#wp-submit') ||
			loginForm.querySelector('button[type="submit"]') ||
			loginForm.querySelector('input[type="submit"]');

		var clientNow = Math.floor(Date.now() / 1000);
		var serverSkew = serverNow - clientNow;
		var lockoutActive = true;
		var timer = null;

		// Prevent a queued Enter/click from submitting at the exact unlock boundary.
		var blockedSubmitAttempted = false;
		var unlockAtMs = 0;
		var unlockGraceMs = 500;

		function getRemainingSeconds() {
			var nowServer = Math.floor(Date.now() / 1000) + serverSkew;
			var remaining = lockoutUntil - nowServer;
			if (remaining < 0) {
				remaining = 0;
			}
			return remaining;
		}

		function formatMMSS(totalSeconds) {
			var minutes = Math.floor(totalSeconds / 60);
			var seconds = totalSeconds % 60;

			var mm = (minutes < 10) ? ('0' + minutes) : String(minutes);
			var ss = (seconds < 10) ? ('0' + seconds) : String(seconds);

			return mm + ':' + ss;
		}

		function setFormBlocked(isBlocked) {
			lockoutActive = !!isBlocked;

			if (submitButton) {
				submitButton.disabled = lockoutActive;
			}

			if (!lockoutActive) {
				unlockAtMs = Date.now();
			}
		}

		function isWithinUnlockGrace() {
			if (!blockedSubmitAttempted || !unlockAtMs) {
				return false;
			}
			return (Date.now() - unlockAtMs) < unlockGraceMs;
		}

		function maybeHideNotice() {
			var notice = countdownNode.closest('.lgre-login-protect-lockout-message');
			if (notice) {
				notice.style.display = 'none';
			}
		}

		function updateCountdown() {
			var remaining = getRemainingSeconds();

			countdownNode.textContent = formatMMSS(remaining);

			if (remaining <= 0) {
				setFormBlocked(false);
				maybeHideNotice();

				if (timer) {
					window.clearInterval(timer);
					timer = null;
				}
			} else {
				setFormBlocked(true);
			}
		}

		function onSubmit(e) {
			if (lockoutActive) {
				blockedSubmitAttempted = true;
				e.preventDefault();
				e.stopPropagation();
				return;
			}

			if (isWithinUnlockGrace()) {
				e.preventDefault();
				e.stopPropagation();
			}
		}

		function onKeyDown(e) {
			if (!lockoutActive) {
				return;
			}

			var key = e.key || e.keyCode;
			if ('Enter' === key || 13 === key) {
				blockedSubmitAttempted = true;
				e.preventDefault();
				e.stopPropagation();
			}
		}

		loginForm.addEventListener('submit', onSubmit, true);
		loginForm.addEventListener('keydown', onKeyDown, true);

		updateCountdown();
		timer = window.setInterval(updateCountdown, 1000);
	}

	initLoginProtectLockout();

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
