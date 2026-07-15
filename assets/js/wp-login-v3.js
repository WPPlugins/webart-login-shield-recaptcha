document.addEventListener('DOMContentLoaded', function () {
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

		if (typeof loginForm.requestSubmit === 'function') {
			if (submitButton) {
				loginForm.requestSubmit(submitButton);
			} else {
				loginForm.requestSubmit();
			}
			return;
		}

		if (typeof loginForm.submit === 'function') {
			loginForm.submit();
		}
	}

	function onSubmit(event) {
		if (isSubmitting) {
			return;
		}

		if (submitButton && submitButton.disabled) {
			return;
		}

		event.preventDefault();
		event.stopPropagation();

		setToken('');
		setStatus('');

		if (!hasGrecaptchaExecute()) {
			setStatus('widget_error');
			submitForm();
			return;
		}

		try {
			window.grecaptcha.ready(function () {
				window.grecaptcha.execute(siteKey, { action: action }).then(function (token) {
					if (typeof token !== 'string' || token === '') {
						setStatus('widget_error');
						submitForm();
						return;
					}

					setToken(token);
					setStatus('ok');
					submitForm();
				}, function () {
					setStatus('widget_error');
					submitForm();
				});
			});
		} catch (e) {
			setStatus('widget_error');
			submitForm();
		}
	}

	loginForm.addEventListener('submit', onSubmit, true);
});
