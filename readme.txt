=== Web-Art Login Shield with reCAPTCHA ===
Contributors: webartdesigning
Donate link: https://www.paypal.me/webartcreativedesign
Tags: security, login, recaptcha, elementor, woocommerce
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.3.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Protect WordPress registrations, logins, Elementor and WooCommerce account forms, reviews and comments with reCAPTCHA v2/v3 and IP controls.

== Description ==

reCAPTCHA verifies form submissions, and Login Protect limits failed login attempts. Both modules start disabled on a fresh installation. The plugin works without ads or an external dashboard.

== Key Features ==

= Protection modes and configuration status =

* Choose reCAPTCHA, Login Protect, or both.
* A configuration overview showing the status of each integration.

= reCAPTCHA settings =

* Google reCAPTCHA v2 checkbox or v3 score-based verification.
* The main reCAPTCHA setting covers native WordPress login, the standard WordPress login form embedded on a page, and WordPress password reset requests.
* Verify keys before activation and set a minimum score for reCAPTCHA v3.
* A separate list of IP addresses exempt from reCAPTCHA verification.

= reCAPTCHA form protection =

* WordPress registration. Protects the native registration form on a single-site installation when public registration is enabled.
* WordPress comments. Covers supported comments on posts and pages, including REST API submissions. Product reviews have a separate setting.
* Elementor Forms. Protection for Classic and Atomic forms also covers supported forms loaded dynamically or displayed in popups.
* Elementor Login. reCAPTCHA, login messages in the widget, and an optional logout redirect. The form and login integration settings require active Elementor and Elementor Pro installations.
* WooCommerce customer login. Protects the native classic customer login form.
* WooCommerce customer registration. Protects the classic customer registration form.
* WooCommerce password reset requests. Protects the form used to request a password reset link.
* WooCommerce product reviews. Protects the standard review form and the Review your order form when available.
* WordPress registration and comments and the four WooCommerce integrations above have separate switches and individual left, center, or right alignment settings for reCAPTCHA v2.
* An optional WooCommerce logout redirect to an address on the same site.

= Login Protect =

* Failed-login attempt counting and temporary lockouts by IP address.
* Configurable attempt limit, counting window, lockout duration, and message, plus a trusted IP list.
* An active lockout countdown and support for concurrent login attempts.
* Optional protection for REST API authentication, including native WordPress Application Passwords.
* Optional XML-RPC login protection and additional safeguards for selected methods.
* Works independently of reCAPTCHA.

= Advanced login URL =

* An optional custom WordPress login URL, protection for the default login URL, and restricted dashboard access for signed-out visitors.
* Support for logout and password reset links.
* Emergency recovery using a constant in `wp-config.php`.

= IP blocklist =

* Permanent IP blocking for requests handled by WordPress.
* Blocking content served directly by the host or CDN, such as cached pages, depends on the configuration of those services.
* Optional notes in `IP | reason` format and an emergency recovery option.

= Events, unblocking, and uninstall =

* A local log of recent events with their source, type, and time, plus a manual clear option.
* A view of active Login Protect lockouts with options to unblock one or all listed IP addresses.
* Optional removal of stored plugin data during uninstall.

== External Services ==

The plugin uses Google's reCAPTCHA scripts and verification service when an administrator enables protection or runs a key verification test. The script may also load for visitors whose IP addresses are exempt from verification on a protected form. [Google reCAPTCHA](https://cloud.google.com/security/products/recaptcha)

The visitor's browser connects directly to Google. Google may process device, browser, and interaction data and set the `_GRECAPTCHA` cookie under its policies. [Google Privacy Policy](https://policies.google.com/privacy) · [Google Terms of Service](https://policies.google.com/terms)

For server-side verification, Login Shield sends Google the reCAPTCHA token, configured secret key, and visitor's IP address when available. Data sent by Elementor's native reCAPTCHA depends on the Elementor configuration. The plugin sends no telemetry, analytics, or usage data to its author.

== Privacy ==

Login Shield uses a session cookie to keep each visitor's sign-in separate on protected Elementor login forms.

The site may store the following security data locally.

* IP addresses, failed-attempt counts, and lockout timestamps.
* A username or email address associated with a lockout.
* Recent events with an IP address, username or email address, source, type, and timestamp.
* The latest reCAPTCHA configuration or connection error for troubleshooting.
* Permanently blocked IP addresses and any notes provided by the administrator.

Inactive Login Protect records are eligible for removal after seven days by default. Active lockouts are retained until they expire. The event log keeps up to 30 entries with a default retention period of 30 days. The plugin removes expired data during a subsequent cleanup run or relevant operation.

WordPress privacy tools export and erase successful sign-in records linked to the authenticated account. Unverified records, including older entries without a verified account link, remain subject to retention or administrator cleanup. Administrators remove addresses from the permanent blocklist. The uninstall cleanup option removes stored plugin data when the plugin is uninstalled.

== Installation ==

1. Install and activate the plugin.
2. Create or locate a reCAPTCHA key in Google Cloud and add your site's domain to it. [Google setup instructions](https://docs.cloud.google.com/recaptcha/docs/create-key-website)
3. Use a checkbox key for v2 or a score-based key for v3. In Login Shield, enter the Site Key (Key ID) and its matching Secret Key for `siteverify`. Keep the Secret Key private. [Google documentation on legacy secret keys](https://docs.cloud.google.com/recaptcha/docs/reconcile-legacy-terminology)
4. Select the matching reCAPTCHA version and run key verification. Successful verification activates the selected mode and clears the saved keys for the other mode. For v3, set the minimum accepted score.
5. Enable the form integrations and additional protection modules you need.
6. If you configure a custom login URL, keep it in a safe place.

== Frequently Asked Questions ==

= What does the reCAPTCHA v3 score threshold mean? =
Google returns a score between 0 and 1. A score below the configured threshold results in rejection.

= What happens if an Elementor Form already uses native reCAPTCHA? =
Elementor runs its own verification when native reCAPTCHA is working on a Classic form. If a protected Classic form has a native reCAPTCHA field with an inactive or incomplete setup, Login Shield stops the submission. On an Atomic form, Login Shield lets Elementor run verification when it recognizes active reCAPTCHA Score, available in Elementor Pro 4.4 and later. Other supported forms use the protection enabled in Login Shield. Configure native reCAPTCHA in Elementor. [Elementor documentation](https://elementor.com/help/recaptcha-elementor-integration/)

= Which WooCommerce forms are protected? =
With the corresponding settings enabled, reCAPTCHA protects classic customer login and registration, password reset requests, standard product reviews, and supported Review your order forms. Checkout, the Store API, and the form for setting a new password from a reset link are outside this scope.

= Does Login Protect count attempts from the native WooCommerce login form? =
Login Protect counts attempts in WordPress login and the supported Elementor Login flow. A separate reCAPTCHA option is available for native WooCommerce login.

= What happens if I set the attempt limit or lockout duration to 0? =
Setting either value to 0 disables new Login Protect lockouts.

= Does WordPress comment protection work through the REST API? =
Yes. With comment protection enabled, the plugin verifies supported REST API submissions. WooCommerce product reviews have a separate setting. Support for third-party comment forms depends on how they integrate with WordPress.

= What happens when reCAPTCHA verification fails? =
The plugin rejects submissions that require verification. This also applies when Google is unavailable.

= Does REST API protection cover Application Passwords? =
Yes. It covers native WordPress Application Passwords. Login Shield excludes Application Password values from its settings and event log. WooCommerce API keys are outside this scope.

= How can I recover access after changing the login URL or enabling IP blocking? =
With administrative access to the site files, use `LGRE_DISABLE_ADVANCED_LOGIN` or `LGRE_DISABLE_IP_BLOCKING` in `wp-config.php`. Remove the constant after restoring access.

= Does the plugin use reverse proxy headers? =
By default, the plugin uses the IP address of the direct connection. Using addresses forwarded by a proxy requires explicitly enabling that option in the site configuration and specifying trusted proxies.

= Should the custom login URL be cached? =
Exclude it from full-page caching. Set the exclusion in your caching plugin, hosting panel, or CDN, depending on which service serves the cached pages.

= What does Tested up to mean? =
It indicates the WordPress release series used to test the plugin. Integrations also depend on the versions of WooCommerce or Elementor, the theme, and cache settings.

== Screenshots ==

1. reCAPTCHA settings panel
2. Login Protect settings panel
3. Security event log and blocked IP list
4. WordPress login screen
5. Elementor Login widget
6. Elementor Form

== Changelog ==

= 1.3.1 =

* Hardening. The AJAX login integration for the Elementor Pro login widget is now loaded only when Elementor Pro is active.
* Security. reCAPTCHA secret keys are masked in the settings screen.
* Performance. Forms no longer send an extra request to check the reCAPTCHA IP allowlist when the allowlist is empty.
* Performance. Settings read on every page load are now stored so WordPress loads them together, which saves up to four database queries per page. Existing sites are updated the next time an administrator opens the dashboard.
* Fix. Expired or reused reCAPTCHA tokens are no longer reported as configuration errors.
* Fix. Backslashes are kept in the lockout message and in the WooCommerce logout redirect URL.
* Fix. Key verification events now have their own label in the security log.
* Maintenance. Removed unreachable code and a duplicate constant. Atomic Forms widget alignment is now validated.

= 1.3.0 =

* Compatibility. Improved compatibility with page caching for WordPress and WooCommerce forms and comments. reCAPTCHA exemptions are applied individually to visitors.
* Compatibility. Improved reCAPTCHA in Elementor Classic, Login, and Atomic, including popups and first submissions. Improved protection for Elementor sign-ins on cached pages.
* Security. Kept server-side reCAPTCHA verification and made IPv4 and IPv6 matching consistent across exemption lists. Preserved the WordPress-level IP blocklist.
* Security. Improved handling of active Login Protect lockouts and made reCAPTCHA checks more consistent across supported forms.
* Privacy. Separated individual Login Protect lockout status from publicly served page content.
* Privacy. Corrected how security records are matched to accounts for personal data export and erasure.
* Compatibility. Removed automatic .htaccess management, page cache management, and LiteSpeed purging. Retained protections against caching login responses.
* Maintenance. Removed unused helpers and obsolete code. Simplified comments and formatting while preserving integration behavior.
* Privacy. Updated the built-in WordPress privacy policy text to cover native registration and supported WooCommerce product reviews.
* Privacy. The security log records sign-in activity only when the relevant login protection applies.
* Fix. Kept existing reCAPTCHA settings active if a change could not be saved.
* Security. Strengthened protection for the native WordPress registration form.
* Security. Improved safeguards for unlocking IP addresses and clearing the security log.
* Performance. Reduced the work done by protection scripts when loading WooCommerce and WordPress comment forms dynamically.
* Compatibility. Prevented duplicate verification in Atomic forms using Elementor Pro's native reCAPTCHA Score. Kept protected Atomic forms covered when native verification is unavailable.
* Security. Strengthened validation of IP addresses forwarded by proxies. Using these addresses requires explicitly enabling the option and specifying trusted proxies.
* Feature. Added optional reCAPTCHA v2/v3 to the native WordPress registration form when public registration is enabled. The settings panel shows configuration status and English and Polish labels.
* Feature. Added separate reCAPTCHA v2/v3 protection for WooCommerce product reviews in the standard form and Review your order. The settings panel shows configuration status and English and Polish labels.
* UI. Added WordPress comments and all WooCommerce reCAPTCHA options to the configuration overview in the same order as the form settings, with English and Polish labels.
* Feature. Added optional server-side reCAPTCHA v2/v3 protection for native WooCommerce customer login, classic registration, and password reset requests.
* Feature. Added optional reCAPTCHA v2/v3 protection for native WordPress comments, including supported classic and REST API submissions.
* Fix. Improved replies to comments in the WordPress dashboard with reCAPTCHA enabled. Public comment forms remain protected.
* Fix. Kept comment protection configurable for published content with open comments when new comments are closed by default.
* UI. The settings panel checks which public post types support comments and explains when the setting is unavailable.
* Fix. Initialize reCAPTCHA on dynamically added WooCommerce and WordPress comment forms without duplicate handlers.
* Fix. Require Elementor and Elementor Pro to be active for the Form and Login widget reCAPTCHA settings.
* UI. The settings panel indicates when Elementor Pro is missing.
* Feature. Added an optional WooCommerce logout redirect.
* UI. Added separate form protection controls and reCAPTCHA v2 alignment settings.
* UI. Unified reCAPTCHA v2 styling across supported forms using a shared stylesheet while preserving alignment settings.
* Reliability. Improved reCAPTCHA v3 loading when multiple forms share a page and retrying after a loading error.
* Maintenance. Updated frontend asset versions for cache invalidation and synchronized release metadata to 1.3.0.
* Documentation. Clarified Google key setup, Atomic Forms support, reCAPTCHA exemptions, data retention, compatibility limits, and the scope of WordPress-level IP blocking.
* Feature. Added reCAPTCHA v2/v3 protection for the standard WordPress login form embedded on a page.
* Fix. Prevented the same reCAPTCHA token from being verified twice during a single native WordPress login attempt.
* Fix. Protected Elementor Classic forms reject submissions if they contain a native reCAPTCHA field with an inactive or incomplete Elementor configuration.
* Fix. Improved reCAPTCHA compatibility with the native WooCommerce password reset request form.
* Fix. Multisite network activation, deactivation, and new site setup now use the correct network.
* Testing. Verified core protection features in WordPress and integrations with Elementor and WooCommerce.

= 1.2.6 =

* UI: Added the plugin version, changelog and support links to the admin header.
* UI: Improved mobile responsiveness of the redesigned admin settings interface.
* Localization: Refined English interface text and Polish translations for clarity and consistency.

= 1.2.5 =

* UI: Refreshed the WordPress admin settings page with a card-based layout, updated icons, colors, spacing and typography.

= 1.2.4 =

* Diagnostics: Include only the failed option name in administrator reCAPTCHA v3 activation errors; keep activation and rollback behavior unchanged.
* Security: Add reCAPTCHA v2/v3 protection to native WordPress password reset requests.
* Fix: Wait up to 10 seconds for the password reset reCAPTCHA v2 API and allow initialization to be retried on submit without creating duplicate widgets.
* Fix: Share a 10-second deadline between reCAPTCHA v3 API availability and token acquisition on password reset requests, ignoring late callbacks.
* Security: Reject password reset CAPTCHA tokens longer than 8192 bytes before sanitization and Google verification, without adding a CAPTCHA failure event.
* Documentation: Normalize spacing in the readme security and external service sections and changelog without changing their substantive content.
* Documentation: Clarify essential English comments about admin module loading and XML-RPC filter ordering without changing runtime behavior.

= 1.2.3 =

* Documentation: Update the implemented Atomic Forms support scope and clarify that native CAPTCHA field detection applies to classic Elementor Pro Forms.
* Security: Compare reCAPTCHA v3 actions exactly without case folding or character removal in login, form and admin verification.
* Security: Require a boolean true success value in both reCAPTCHA v2 server-side validators; reject non-boolean verification responses.
* Security: Match login action exclusions exactly so noncanonical action values cannot bypass reCAPTCHA or Login Protect on WordPress login requests.
* Fix: Match equivalent IPv6 spellings in the global IP blocklist, including compressed, expanded and mixed-case forms, while keeping IPv4 and IPv6 address families distinct.
* Fix: Count in-flight Login Protect requests toward the attempt limit and preserve active blocks during concurrent authentication.
* Fix: Count failed logins within a fixed window starting at the first failure, without extending the window on subsequent failures.
* Fix: Match equivalent IPv6 addresses in the Login Protect allowlist.
* Fix: Bound Elementor Login lockout-status requests, allow retries after timeouts, and ignore late responses.
* Fix: Recover reCAPTCHA v3 admin verification after empty or invalid tokens and deferred API errors, bound server requests, and ignore late token callbacks.
* Security: Require a boolean success response and a finite numeric score from 0 to 1 for reCAPTCHA v3 verification, including when the configured threshold is zero.
* Fix: Refresh Elementor Login v3 session nonces before authentication, recognize sessions opened in another tab, and bound API loading and login requests while ignoring late responses.
* Fix: Prevent overlapping WP Login v3 token requests, bound Google API waits, handle deferred API exceptions, and preserve server-side rejection when token acquisition fails.
* Fix: Respect the Elementor Login CAPTCHA setting independently of Login Protect so disabling CAPTCHA does not block logins while attempt limiting remains active.
* Compatibility: Add reCAPTCHA v2/v3 integration for Elementor Atomic Forms, including Atomic field serialization, server-side verification before form actions, and removal of internal CAPTCHA fields from submission data.
* Reliability: Reset Atomic Forms CAPTCHA tokens after submissions and validation failures, and prevent overlapping submissions while a request is pending.
* Fix: Bound classic Elementor Forms v3 token requests, ignore late callbacks, isolate concurrent forms, and recover from API errors or browser validation failures without reusing stale tokens.
* Fix: Refresh the Elementor Login v2 session nonce before submitting credentials and reload stale login forms when another tab is already signed in.
* Reliability: Bound Elementor Login v2 session and authentication requests, recover the form after timeouts, and ignore late responses without automatically replaying credentials.
* Fix: Reset classic Elementor Forms reCAPTCHA v2 after successful submissions and submission errors so retries obtain a fresh token while preserving entered fields and other forms.
* Maintenance: Correct input-handling warnings in the Atomic Forms integration, keep essential code comments in English, and invalidate cached frontend assets when their files change.
* Maintenance: Synchronize version 1.2.3 across the plugin header, runtime constant, readme stable tag, admin fallback and translation metadata.

= 1.2.2 =

* Compatibility: Removed automatic reading, writing and synchronization of LiteSpeed Cache persistent exclusion settings.
* Compatibility: Kept only request-local no-cache signaling and targeted purging of the custom login URL; the plugin does not perform global cache, Object Cache/Redis or CSS/JS purges.
* Reliability: Deactivation and uninstall no longer modify LiteSpeed Cache configuration; persistent exclusions created by version 1.2.1 are left untouched.
* Regression safety: Kept reCAPTCHA v2/v3, IP allowlist, Login Protect and Elementor authentication/form flows unchanged from version 1.2.1.
* Fix: Kept the successful lost-password confirmation on the custom login endpoint instead of resolving the default wp-login.php redirect to a 404 route.
* Fix: Preserved complete password-reset links on the custom login endpoint, including safe URL encoding of usernames with spaces so the reset key and action are not truncated by email clients.

= 1.2.1 =

* Fix: Prevented full-page caching of the custom login endpoint so reCAPTCHA and IP allowlist decisions remain consistent with the current request.
* Compatibility: Added lifecycle-managed LiteSpeed Cache exclusions for the custom login endpoint, runtime no-cache signaling, targeted URL purging, and cleanup after slug changes, disabling masking, deactivation, or deletion.

= 1.2.0 =

* Feature: Added Google reCAPTCHA v3 with selectable v2/v3 configuration, action and score validation for wp-login.php, Elementor Login and Elementor Forms; existing installations remain configured for v2 by default.
* Feature: Added scoped frontend loading for protected Elementor widgets and forms, including dynamically inserted content and Elementor popups.
* Feature: Extended optional REST API Login Protect coverage to native WordPress Application Password authentication.
* Security: Strengthened reCAPTCHA hostname validation and fail-closed handling across protected authentication and form submission flows.
* Security: Hardened Login Protect state management, concurrent authentication handling and lockout enforcement.
* Security: Improved Advanced Login routing and request validation across multisite, subdirectory and non-standard WordPress configurations.
* Compatibility: Improved independent reCAPTCHA rendering scopes for Elementor Login and Elementor Forms and skipped forms containing native Elementor reCAPTCHA fields.
* Compatibility: Kept authentication errors, remaining attempts and active lockouts inside Elementor Login widgets and ensured configured logout redirects remain in the current browser tab.
* Reliability: Added multisite network activation support, automatic initialization for newly created sites, lifecycle cleanup and configuration recovery.
* Privacy: Added scheduled retention cleanup, privacy export and erasure integration, and expanded documentation for external services and locally stored data.
* Performance: Moved large plugin options out of autoload where supported.
* Tweak: Updated the admin interface, diagnostics and translations.

= 1.1.1 =

* Compatibility: Tested with WordPress 7.0.
* Tweak: Updated plugin metadata for WordPress 7.0 compatibility.

= 1.1.0 =

* Feature: Added a permanent IP blocklist returning HTTP 403 for blocked requests processed by WordPress; requests served without loading WordPress, such as cached pages or static files, are outside this PHP-level protection.
* UX: Separated and standardized admin status labels for permanent and temporary IP blocks.
* UX: Documented optional IP | reason note support for the reCAPTCHA allowlist and Login Protect trusted IPs.
* Security: Login Protect lockouts on wp-login.php now return HTTP 429 with a Retry-After header for active lockouts on login attempts.
* UX: Added a wp-login.php lockout countdown notice and temporary submit blocking during an active lockout.
* Fix: Improved login-screen messaging when a new lockout is triggered.
* Hardening: Reduced unnecessary request inspection by limiting wp-login.php POST attempt detection to relevant contexts.
* Recovery: Added wp-config.php kill-switch constants for Advanced login URL and IP Blocking.

= 1.0.1 =

* Feature: Added left, center and right reCAPTCHA alignment options for Elementor Login and Elementor Forms.
* Security: Improved input sanitization for FastCGI and Nginx environments.
* Performance: Disabled reCAPTCHA rendering in the Elementor editor.
* Fix: Stabilized Elementor Forms reCAPTCHA alignment in multi-column layouts with column gaps.
* UX: Simplified and unified configuration status labels in the admin settings.
* Tweak: General code hardening and stricter type handling.

= 1.0.0 =

* Initial release.

== Legal ==

The plugin icon and WordPress.org directory banners were created by Web-Art Creative Design and are licensed under GPLv2 or later.

reCAPTCHA is a trademark of Google LLC.
Elementor is a trademark of Elementor Ltd.
WooCommerce and its associated designs are trademarks of Automattic Inc.
This plugin is not affiliated with, endorsed by, or sponsored by Google LLC, Elementor Ltd., or Automattic Inc.
