/* ================================================================
   KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
   ================================================================
   static/js/script.js

   Talks to the existing Flask API exactly as implemented in app.py:
       POST   /analyze          { password }
       POST   /generate         { length, uppercase, lowercase, numbers, symbols, exclude_similar }
       POST   /save-password    { password }
       GET    /history          -> { entries, statistics }
       DELETE /history/<id>
       DELETE /history
       GET    /report?format=json|pdf

   No routes, methods, or JSON field names are altered anywhere in
   this file - every fetch() call and every property access below
   matches app.py's existing responses exactly.

   Structure note: this file is loaded via a plain <script defer>
   tag (not type="module"), so real ES6 `import`/`export` syntax is
   not used here - it would silently fail to share scope with a
   non-module script tag, and changing the tag would mean editing
   templates/index.html, which this task does not include. "Modular"
   is instead achieved with ES6 classes and const object-literal
   modules, each with a single responsibility, all namespaced inside
   one top-level IIFE so nothing leaks into the global scope.
   ================================================================ */

(() => {
	'use strict';

	/* ============================================================
	   1. CONFIGURATION
	   ============================================================ */
	const CONFIG = {
		endpoints: {
			analyze: '/analyze',
			generate: '/generate',
			savePassword: '/save-password',
			history: '/history',
			report: '/report'
		},
		debounceMs: 650,
		retryAttempts: 2,
		retryBackoffMs: 450,
		toastDurationMs: 4200,
		gaugeAnimationMs: 700,
		// Score-band colors, kept in sync with the hex values used as
		// CSS custom properties in static/css/style.css.
		scoreBands: [
			{ max: 20, color: '#ff4057', label: 'Very Weak' },
			{ max: 40, color: '#ff7a30', label: 'Weak' },
			{ max: 60, color: '#ffb020', label: 'Fair' },
			{ max: 80, color: '#00e0ff', label: 'Strong' },
			{ max: 100, color: '#3dffa0', label: 'Excellent' }
		]
	};


	/* ============================================================
	   2. DOM CACHE
	   Every element this script touches, looked up once.
	   ============================================================ */
	const dom = {
		// Header / navigation
		navToggle: document.getElementById('nav-toggle'),
		primaryNav: document.getElementById('primary-nav'),
		navLinks: Array.from(document.querySelectorAll('.nav-link[data-view]')),
		modalOpenTriggers: Array.from(document.querySelectorAll('[data-modal]')),

		// Views
		views: Array.from(document.querySelectorAll('.view[data-view-panel]')),

		// Password analyzer
		passwordInput: document.getElementById('password-input'),
		togglePasswordBtn: document.getElementById('toggle-password-visibility'),
		analyzeBtn: document.getElementById('analyze-btn'),
		savePasswordBtn: document.getElementById('save-password-btn'),
		resultsRegion: document.getElementById('results-region'),

		// Gauge
		gaugeFill: document.getElementById('gauge-fill'),
		gaugeScore: document.getElementById('gauge-score'),
		strengthLabel: document.getElementById('strength-label'),

		// Stat cards
		entropyValue: document.getElementById('entropy-value'),
		crackTimeValue: document.getElementById('crack-time-value'),
		strengthValue: document.getElementById('strength-value'),
		riskValue: document.getElementById('risk-value'),

		// Suggestions
		suggestionsList: document.getElementById('suggestions-list'),

		// History
		historyTableBody: document.getElementById('history-table-body'),
		clearHistoryBtn: document.getElementById('clear-history-btn'),
		exportJsonBtn: document.getElementById('export-json-btn'),
		exportPdfBtn: document.getElementById('export-pdf-btn'),
		sortButtons: Array.from(document.querySelectorAll('.sort-btn[data-sort-key]')),

		// Statistics
		statTotal: document.getElementById('stat-total'),
		statAverage: document.getElementById('stat-average'),
		statReuse: document.getElementById('stat-reuse'),
		statStrong: document.getElementById('stat-strong'),
		statWeak: document.getElementById('stat-weak'),
		chartFillStrong: document.getElementById('chart-fill-strong'),
		chartFillWeak: document.getElementById('chart-fill-weak'),
		chartValueStrong: document.getElementById('chart-value-strong'),
		chartValueWeak: document.getElementById('chart-value-weak'),

		// Generator modal
		generatorModal: document.getElementById('generator-modal'),
		generatorForm: document.getElementById('generator-form'),
		closeGeneratorBtn: document.getElementById('close-generator-btn'),
		genLengthRange: document.getElementById('gen-length-range'),
		genLengthValue: document.getElementById('gen-length-value'),
		genUppercase: document.getElementById('gen-uppercase'),
		genLowercase: document.getElementById('gen-lowercase'),
		genNumbers: document.getElementById('gen-numbers'),
		genSymbols: document.getElementById('gen-symbols'),
		genExcludeSimilar: document.getElementById('gen-exclude-similar'),
		generatePasswordBtn: document.getElementById('generate-password-btn'),
		generatedPasswordOutput: document.getElementById('generated-password-output'),
		copyPasswordBtn: document.getElementById('copy-password-btn'),
		copyFeedback: document.getElementById('copy-feedback'),

		// Ambient / feedback
		particleCanvas: document.getElementById('particle-canvas'),
		toastRegion: document.getElementById('toast-region')
	};


	/* ============================================================
	   3. GENERAL UTILITIES
	   ============================================================ */

	/** Waits for the given number of milliseconds. */
	const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

	/**
	 * Returns a debounced version of `fn` that only runs after `delay`
	 * milliseconds of silence. Used for live, as-you-type analysis.
	 */
	function debounce(fn, delay) {
		let timerId = null;
		return (...args) => {
			clearTimeout(timerId);
			timerId = setTimeout(() => fn(...args), delay);
		};
	}

	/** Escapes text before it is inserted as HTML, preventing injection. */
	function escapeHtml(value) {
		const div = document.createElement('div');
		div.textContent = String(value ?? '');
		return div.innerHTML;
	}

	/** Formats an ISO timestamp (as stored by database/kanri.py) for display. */
	function formatDate(isoString) {
		if (!isoString) return 'Unknown date';
		const date = new Date(isoString);
		if (Number.isNaN(date.getTime())) return isoString;
		return date.toLocaleString(undefined, {
			year: 'numeric', month: 'short', day: 'numeric',
			hour: '2-digit', minute: '2-digit'
		});
	}

	/**
	 * Re-triggers a CSS animation class on an element by removing it,
	 * forcing a reflow, and re-adding it - used for the brief "flash"
	 * feedback after generating or copying a password.
	 */
	function flashElement(element, className) {
		if (!element) return;
		element.classList.remove(className);
		// Reading offsetWidth forces the browser to reflow, so the
		// class removal above is committed before we re-add it below -
		// otherwise the animation would not restart on rapid repeats.
		void element.offsetWidth;
		element.classList.add(className);
	}

	/** Looks up the themed color + label for a given 0-100 score. */
	function getScoreBand(score) {
		const numericScore = Number(score) || 0;
		return CONFIG.scoreBands.find((band) => numericScore <= band.max) || CONFIG.scoreBands[CONFIG.scoreBands.length - 1];
	}

	/**
	 * Fetches a URL with automatic retry on network failure or 5xx
	 * server errors. Client errors (4xx, e.g. a 409 reuse rejection)
	 * are returned immediately without retrying, since retrying an
	 * identical request would just fail identically.
	 */
	async function fetchWithRetry(url, options = {}, attemptsLeft = CONFIG.retryAttempts) {
		try {
			const response = await fetch(url, options);
			if (!response.ok && response.status >= 500 && attemptsLeft > 0) {
				await wait(CONFIG.retryBackoffMs * (CONFIG.retryAttempts - attemptsLeft + 1));
				return fetchWithRetry(url, options, attemptsLeft - 1);
			}
			return response;
		} catch (networkError) {
			if (attemptsLeft > 0) {
				await wait(CONFIG.retryBackoffMs * (CONFIG.retryAttempts - attemptsLeft + 1));
				return fetchWithRetry(url, options, attemptsLeft - 1);
			}
			throw networkError;
		}
	}

	/**
	 * Performs a JSON API request and returns the parsed body.
	 * Throws a descriptive Error (using the API's own "error" field
	 * when present) if the response was not OK, so callers can catch
	 * one exception type and show it in a toast.
	 */
	async function requestJSON(url, options = {}) {
		const response = await fetchWithRetry(url, {
			...options,
			headers: { 'Content-Type': 'application/json', ...(options.headers || {}) }
		});

		let body = null;
		try {
			body = await response.json();
		} catch (parseError) {
			body = null;
		}

		if (!response.ok) {
			const message = (body && body.error) ? body.error : `Request failed with status ${response.status}.`;
			throw new Error(message);
		}

		return body;
	}


	/* ============================================================
	   4. RUNTIME STYLE INJECTION
	   Small, purely presentational pieces (loading spinner, the
	   entropy progress bar) that were not part of the delivered
	   stylesheet. Injected once at startup rather than editing
	   static/css/style.css.
	   ============================================================ */
	function injectRuntimeStyles() {
		const style = document.createElement('style');
		style.textContent = `
			.kagami-spinner {
				display: inline-block;
				width: 15px;
				height: 15px;
				border: 2px solid rgba(255, 255, 255, 0.3);
				border-top-color: currentColor;
				border-radius: 50%;
				animation: kagami-spin 0.7s linear infinite;
				vertical-align: -2px;
				margin-right: 0.5rem;
			}
			@keyframes kagami-spin {
				to { transform: rotate(360deg); }
			}
			.btn[aria-busy="true"], .icon-btn[aria-busy="true"] {
				opacity: 0.7;
				pointer-events: none;
			}
			.kagami-progress-track {
				margin-top: 0.6rem;
				height: 6px;
				border-radius: 999px;
				background: rgba(255, 255, 255, 0.08);
				overflow: hidden;
			}
			.kagami-progress-fill {
				height: 100%;
				width: 0%;
				border-radius: 999px;
				background: linear-gradient(90deg, #00e0ff, #9d3fff);
				transition: width 0.7s cubic-bezier(0.4, 0, 0.2, 1);
			}
			@media (prefers-reduced-motion: reduce) {
				.kagami-spinner { animation-duration: 1.4s; }
				.kagami-progress-fill { transition-duration: 0.001ms; }
			}
		`;
		document.head.appendChild(style);
	}

	/**
	 * Toggles a button into/out of a "loading" state: disables it,
	 * marks it aria-busy, and swaps in a small spinner + label while
	 * preserving the original content to restore afterward.
	 */
	function setButtonLoading(button, isLoading, loadingLabel) {
		if (!button) return;

		if (isLoading) {
			if (!button.dataset.originalContent) {
				button.dataset.originalContent = button.innerHTML;
			}
			button.disabled = true;
			button.setAttribute('aria-busy', 'true');
			button.innerHTML = `<span class="kagami-spinner" aria-hidden="true"></span><span>${escapeHtml(loadingLabel || 'Working\u2026')}</span>`;
		} else {
			button.disabled = false;
			button.removeAttribute('aria-busy');
			if (button.dataset.originalContent) {
				button.innerHTML = button.dataset.originalContent;
			}
		}
	}


	/* ============================================================
	   5. TOAST NOTIFICATIONS
	   ============================================================ */
	const Toast = {
		show(message, type = 'info') {
			if (!dom.toastRegion) return;

			const toastEl = document.createElement('div');
			toastEl.className = `toast${type === 'error' ? ' toast-error' : ''}${type === 'success' ? ' toast-success' : ''}`;
			toastEl.setAttribute('role', 'status');
			toastEl.textContent = message;

			dom.toastRegion.appendChild(toastEl);

			setTimeout(() => {
				toastEl.style.transition = 'opacity 300ms ease';
				toastEl.style.opacity = '0';
				setTimeout(() => toastEl.remove(), 320);
			}, CONFIG.toastDurationMs);
		},
		success(message) { this.show(message, 'success'); },
		error(message) { this.show(message, 'error'); }
	};


	/* ============================================================
	   6. CIRCULAR GAUGE + STAT ANIMATION
	   ============================================================ */
	const Gauge = {
		currentDisplayedScore: 0,

		/** Applies a themed color to every element that reads var(--score-color). */
		applyThemeColor(hexColor) {
			document.documentElement.style.setProperty('--score-color', hexColor);
		},

		/** Animates the circular ring and the numeric score readout together. */
		animateTo(targetScore) {
			const clamped = Math.max(0, Math.min(100, Number(targetScore) || 0));
			const band = getScoreBand(clamped);

			this.applyThemeColor(band.color);
			if (dom.gaugeFill) {
				dom.gaugeFill.style.setProperty('--gauge-percent', clamped);
			}
			if (dom.strengthLabel) {
				dom.strengthLabel.textContent = band.label;
			}

			this._animateNumber(this.currentDisplayedScore, clamped, CONFIG.gaugeAnimationMs);
			this.currentDisplayedScore = clamped;
		},

		/** Resets the gauge to its initial, empty state. */
		reset() {
			this.applyThemeColor('#00e0ff');
			if (dom.gaugeFill) dom.gaugeFill.style.setProperty('--gauge-percent', 0);
			if (dom.gaugeScore) dom.gaugeScore.textContent = '\u2014';
			if (dom.strengthLabel) dom.strengthLabel.textContent = 'Awaiting input';
			this.currentDisplayedScore = 0;
		},

		/** Counts the score readout smoothly from `from` to `to`. */
		_animateNumber(from, to, durationMs) {
			if (!dom.gaugeScore) return;
			const startTime = performance.now();

			const step = (now) => {
				const elapsed = now - startTime;
				const progress = Math.min(1, elapsed / durationMs);
				const eased = 1 - Math.pow(1 - progress, 3); // ease-out-cubic
				const currentValue = Math.round(from + (to - from) * eased);
				dom.gaugeScore.textContent = String(currentValue);

				if (progress < 1) {
					requestAnimationFrame(step);
				}
			};

			requestAnimationFrame(step);
		}
	};

	/**
	 * Creates (once) and updates a small linear progress bar under the
	 * Entropy stat card, scaled against a 128-bit reference so a
	 * strongly random password reads as roughly "full".
	 */
	function renderEntropyProgressBar(entropyBits) {
		if (!dom.entropyValue) return;
		const card = dom.entropyValue.closest('.stat-card');
		if (!card) return;

		let track = card.querySelector('.kagami-progress-track');
		if (!track) {
			track = document.createElement('div');
			track.className = 'kagami-progress-track';
			track.innerHTML = '<div class="kagami-progress-fill"></div>';
			card.appendChild(track);
		}

		const fill = track.querySelector('.kagami-progress-fill');
		const percent = Math.max(2, Math.min(100, (Number(entropyBits) || 0) / 128 * 100));
		fill.style.width = `${percent}%`;
	}


	/* ============================================================
	   7. NAVIGATION (view switching, mobile menu, modal triggers)
	   ============================================================ */
	const Nav = {
		init() {
			dom.navLinks.forEach((link) => {
				link.addEventListener('click', () => this.switchView(link.dataset.view));
			});

			dom.modalOpenTriggers.forEach((trigger) => {
				trigger.addEventListener('click', () => this.openModal(trigger.dataset.modal));
			});

			if (dom.navToggle && dom.primaryNav) {
				dom.navToggle.addEventListener('click', () => this.toggleMobileNav());
			}

			if (dom.closeGeneratorBtn && dom.generatorModal) {
				dom.closeGeneratorBtn.addEventListener('click', () => dom.generatorModal.close());
			}

			// Clicking the dialog's own backdrop (outside its content box) closes it.
			if (dom.generatorModal) {
				dom.generatorModal.addEventListener('click', (event) => {
					if (event.target === dom.generatorModal) {
						dom.generatorModal.close();
					}
				});
			}
		},

		switchView(viewName) {
			if (!viewName) return;

			dom.views.forEach((section) => {
				section.hidden = section.dataset.viewPanel !== viewName;
			});

			dom.navLinks.forEach((link) => {
				const isActive = link.dataset.view === viewName;
				link.classList.toggle('is-active', isActive);
				if (isActive) {
					link.setAttribute('aria-current', 'page');
				} else {
					link.removeAttribute('aria-current');
				}
			});

			// Keep History and Statistics fresh every time they're opened -
			// both are backed by the same GET /history endpoint.
			if (viewName === 'history' || viewName === 'statistics') {
				History.refresh();
			}

			this.closeMobileNav();
		},

		openModal(modalId) {
			const modal = document.getElementById(modalId);
			if (modal && typeof modal.showModal === 'function') {
				modal.showModal();
			}
		},

		toggleMobileNav() {
			const isOpen = dom.primaryNav.classList.toggle('is-open');
			dom.navToggle.setAttribute('aria-expanded', String(isOpen));
		},

		closeMobileNav() {
			dom.primaryNav.classList.remove('is-open');
			dom.navToggle.setAttribute('aria-expanded', 'false');
		}
	};


	/* ============================================================
	   8. PASSWORD VISIBILITY TOGGLE
	   ============================================================ */
	function initPasswordVisibilityToggle() {
		if (!dom.togglePasswordBtn || !dom.passwordInput) return;

		dom.togglePasswordBtn.addEventListener('click', () => {
			const isCurrentlyHidden = dom.passwordInput.type === 'password';
			dom.passwordInput.type = isCurrentlyHidden ? 'text' : 'password';
			dom.togglePasswordBtn.setAttribute('aria-pressed', String(isCurrentlyHidden));
			dom.togglePasswordBtn.setAttribute('aria-label', isCurrentlyHidden ? 'Hide password' : 'Show password');
		});
	}


	/* ============================================================
	   9. ANALYZER (POST /analyze)
	   ============================================================ */
	const Analyzer = {
		lastResult: null,

		init() {
			if (dom.analyzeBtn) {
				dom.analyzeBtn.addEventListener('click', () => this.runAnalysis({ silent: false }));
			}

			if (dom.passwordInput) {
				const debouncedLiveAnalysis = debounce(() => this.runAnalysis({ silent: true }), CONFIG.debounceMs);

				dom.passwordInput.addEventListener('input', () => {
					// Immediate, no-network feedback the instant the user types,
					// ahead of the debounced server-backed analysis below.
					dom.passwordInput.classList.add('is-typing');
					if (dom.passwordInput.value.length === 0) {
						dom.passwordInput.classList.remove('is-typing');
						Gauge.reset();
						this._resetStatCards();
						this._renderSuggestions([]);
						if (dom.resultsRegion) dom.resultsRegion.hidden = true;
						return;
					}
					debouncedLiveAnalysis();
				});
			}

			if (dom.savePasswordBtn) {
				dom.savePasswordBtn.addEventListener('click', () => this.savePassword());
			}
		},

		async runAnalysis({ silent }) {
			const password = dom.passwordInput ? dom.passwordInput.value : '';
			if (!password) {
				if (!silent) Toast.error('Enter a password to analyze first.');
				return;
			}

			if (!silent) setButtonLoading(dom.analyzeBtn, true, 'Analyzing\u2026');

			try {
				const result = await requestJSON(CONFIG.endpoints.analyze, {
					method: 'POST',
					body: JSON.stringify({ password })
				});

				this.lastResult = result;
				this._renderResult(result);

				if (dom.resultsRegion) dom.resultsRegion.hidden = false;
				if (!silent) Toast.success('Analysis complete.');
			} catch (error) {
				Toast.error(error.message || 'Could not analyze this password right now.');
			} finally {
				if (!silent) setButtonLoading(dom.analyzeBtn, false);
				if (dom.passwordInput) dom.passwordInput.classList.remove('is-typing');
			}
		},

		_renderResult(result) {
			Gauge.animateTo(result.score);

			if (dom.entropyValue) dom.entropyValue.textContent = `${result.entropy} bits`;
			if (dom.crackTimeValue) dom.crackTimeValue.textContent = result.crack_time;
			if (dom.strengthValue) dom.strengthValue.textContent = result.strength;
			if (dom.riskValue) {
				dom.riskValue.textContent = result.reuse_detected ? 'Already saved' : 'Not seen before';
			}

			renderEntropyProgressBar(result.entropy);
			this._renderSuggestions(result.suggestions);
		},

		_resetStatCards() {
			if (dom.entropyValue) dom.entropyValue.textContent = '\u2014';
			if (dom.crackTimeValue) dom.crackTimeValue.textContent = '\u2014';
			if (dom.strengthValue) dom.strengthValue.textContent = '\u2014';
			if (dom.riskValue) dom.riskValue.textContent = '\u2014';
		},

		_renderSuggestions(suggestions) {
			if (!dom.suggestionsList) return;
			dom.suggestionsList.innerHTML = '';

			const list = Array.isArray(suggestions) ? suggestions : [];

			if (list.length === 0) {
				const emptyItem = document.createElement('li');
				emptyItem.className = 'suggestion-item is-empty';
				emptyItem.textContent = 'Run an analysis to see personalized recommendations here.';
				dom.suggestionsList.appendChild(emptyItem);
				return;
			}

			list.forEach((suggestion) => {
				// modules/kaizen.py returns { priority, category, message } dicts.
				const message = (suggestion && suggestion.message) ? suggestion.message : String(suggestion);
				const category = suggestion && suggestion.category ? suggestion.category : '';

				let modifierClass = '';
				if (category === 'praise') modifierClass = ' is-good';
				else if (category === 'critical') modifierClass = ' is-critical';

				const item = document.createElement('li');
				item.className = `suggestion-item${modifierClass}`;
				item.textContent = message;
				dom.suggestionsList.appendChild(item);
			});
		},

		async savePassword() {
			const password = dom.passwordInput ? dom.passwordInput.value : '';
			if (!password) {
				Toast.error('Enter and analyze a password before saving it.');
				return;
			}

			setButtonLoading(dom.savePasswordBtn, true, 'Saving\u2026');

			try {
				const result = await requestJSON(CONFIG.endpoints.savePassword, {
					method: 'POST',
					body: JSON.stringify({ password })
				});
				Toast.success(result.message || 'Password saved securely.');
				History.refresh();
			} catch (error) {
				Toast.error(error.message || 'Could not save this password.');
			} finally {
				setButtonLoading(dom.savePasswordBtn, false);
			}
		}
	};


	/* ============================================================
	   10. GENERATOR (POST /generate)
	   ============================================================ */
	const Generator = {
		init() {
			if (dom.genLengthRange && dom.genLengthValue) {
				dom.genLengthRange.addEventListener('input', () => {
					dom.genLengthValue.textContent = dom.genLengthRange.value;
				});
			}

			if (dom.generatePasswordBtn) {
				dom.generatePasswordBtn.addEventListener('click', () => this.generate());
			}

			if (dom.copyPasswordBtn) {
				dom.copyPasswordBtn.addEventListener('click', () => this.copyGeneratedPassword());
			}

			// Prevent the <form method="dialog"> from submitting/closing
			// the dialog on Enter before the Generate button handles it.
			if (dom.generatorForm) {
				dom.generatorForm.addEventListener('submit', (event) => event.preventDefault());
			}
		},

		async generate() {
			const payload = {
				length: Number(dom.genLengthRange ? dom.genLengthRange.value : 16),
				uppercase: Boolean(dom.genUppercase && dom.genUppercase.checked),
				lowercase: Boolean(dom.genLowercase && dom.genLowercase.checked),
				numbers: Boolean(dom.genNumbers && dom.genNumbers.checked),
				symbols: Boolean(dom.genSymbols && dom.genSymbols.checked),
				exclude_similar: Boolean(dom.genExcludeSimilar && dom.genExcludeSimilar.checked)
			};

			if (!payload.uppercase && !payload.lowercase && !payload.numbers && !payload.symbols) {
				Toast.error('Select at least one character type to include.');
				return;
			}

			setButtonLoading(dom.generatePasswordBtn, true, 'Generating\u2026');

			try {
				const result = await requestJSON(CONFIG.endpoints.generate, {
					method: 'POST',
					body: JSON.stringify(payload)
				});

				if (dom.generatedPasswordOutput) {
					dom.generatedPasswordOutput.value = result.password;
					flashElement(dom.generatedPasswordOutput, 'is-flash');
				}
				if (dom.copyFeedback) dom.copyFeedback.textContent = '';
			} catch (error) {
				Toast.error(error.message || 'Could not generate a password right now.');
			} finally {
				setButtonLoading(dom.generatePasswordBtn, false);
			}
		},

		async copyGeneratedPassword() {
			const value = dom.generatedPasswordOutput ? dom.generatedPasswordOutput.value : '';
			if (!value) {
				Toast.error('Generate a password first.');
				return;
			}

			const succeeded = await copyToClipboard(value);
			if (succeeded) {
				if (dom.copyFeedback) dom.copyFeedback.textContent = 'Copied to clipboard.';
				if (dom.copyPasswordBtn) flashElement(dom.copyPasswordBtn, 'copy-password-btn-flash');
				Toast.success('Password copied to clipboard.');
			} else {
				if (dom.copyFeedback) dom.copyFeedback.textContent = 'Could not copy automatically - select and copy manually.';
				Toast.error('Clipboard copy failed.');
			}
		}
	};

	/**
	 * Copies text to the clipboard using the modern Clipboard API,
	 * falling back to a hidden textarea + execCommand for older or
	 * non-secure-context browsers where navigator.clipboard is absent.
	 */
	async function copyToClipboard(text) {
		if (navigator.clipboard && window.isSecureContext) {
			try {
				await navigator.clipboard.writeText(text);
				return true;
			} catch (clipboardError) {
				// Fall through to the legacy method below.
			}
		}

		try {
			const textarea = document.createElement('textarea');
			textarea.value = text;
			textarea.setAttribute('readonly', '');
			textarea.style.position = 'fixed';
			textarea.style.left = '-9999px';
			document.body.appendChild(textarea);
			textarea.select();
			const succeeded = document.execCommand('copy');
			document.body.removeChild(textarea);
			return succeeded;
		} catch (legacyError) {
			return false;
		}
	}


	/* ============================================================
	   11. HISTORY + STATISTICS (GET/DELETE /history)
	   ============================================================ */
	const History = {
		// Cached from the last /history response so column sorting can
		// re-render instantly without another network round trip.
		cachedEntries: [],
		sortKey: 'created_at',
		sortDirection: 'desc',

		init() {
			if (dom.clearHistoryBtn) {
				dom.clearHistoryBtn.addEventListener('click', () => this.clearAll());
			}

			if (dom.exportJsonBtn) {
				dom.exportJsonBtn.addEventListener('click', () => this.exportReport('json'));
			}

			if (dom.exportPdfBtn) {
				dom.exportPdfBtn.addEventListener('click', () => this.exportReport('pdf'));
			}

			if (dom.historyTableBody) {
				// Event delegation: one listener handles every delete
				// button, including rows rendered after this point.
				dom.historyTableBody.addEventListener('click', (event) => {
					const deleteBtn = event.target.closest('.history-delete-btn');
					if (deleteBtn) {
						this.deleteEntry(deleteBtn.dataset.id);
					}
				});
			}

			dom.sortButtons.forEach((button) => {
				button.addEventListener('click', () => this.sortBy(button.dataset.sortKey));
			});
		},

		/** Loads /history once and renders both the table and the statistics cards. */
		async refresh() {
			try {
				const data = await requestJSON(CONFIG.endpoints.history, { method: 'GET' });
				this.cachedEntries = Array.isArray(data.entries) ? data.entries : [];
				this._renderSortedTable();
				this._renderStatistics(data.statistics || {});
			} catch (error) {
				Toast.error(error.message || 'Could not load password history.');
			}
		},

		/** Re-sorts by the given column (toggling direction on repeat clicks) and re-renders. */
		sortBy(key) {
			if (this.sortKey === key) {
				this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
			} else {
				this.sortKey = key;
				this.sortDirection = 'asc';
			}
			this._renderSortedTable();
		},

		_renderSortedTable() {
			const sorted = [...this.cachedEntries].sort((a, b) => {
				const key = this.sortKey;
				let valueA = a[key];
				let valueB = b[key];

				if (key === 'strength') {
					// Strength is a label, not a number - sort by its
					// underlying score instead so "Excellent" reliably
					// outranks "Weak", regardless of alphabetical order.
					valueA = a.score;
					valueB = b.score;
				}

				if (typeof valueA === 'string') valueA = valueA.toLowerCase();
				if (typeof valueB === 'string') valueB = valueB.toLowerCase();

				if (valueA < valueB) return this.sortDirection === 'asc' ? -1 : 1;
				if (valueA > valueB) return this.sortDirection === 'asc' ? 1 : -1;
				return 0;
			});

			this._updateSortIndicators();
			this._renderTable(sorted);
		},

		_updateSortIndicators() {
			dom.sortButtons.forEach((button) => {
				const th = button.closest('th');
				if (!th) return;

				if (button.dataset.sortKey === this.sortKey) {
					th.setAttribute('aria-sort', this.sortDirection === 'asc' ? 'ascending' : 'descending');
				} else {
					th.setAttribute('aria-sort', 'none');
				}
			});
		},

		_renderTable(entries) {
			if (!dom.historyTableBody) return;
			dom.historyTableBody.innerHTML = '';

			if (!entries.length) {
				const emptyRow = document.createElement('tr');
				emptyRow.className = 'history-empty-row';
				emptyRow.innerHTML = '<td colspan="4">No passwords analyzed yet. Save an analysis to build your history.</td>';
				dom.historyTableBody.appendChild(emptyRow);
				return;
			}

			entries.forEach((entry) => {
				const band = getScoreBand(entry.score);
				const row = document.createElement('tr');
				row.innerHTML = `
					<td>${escapeHtml(formatDate(entry.created_at))}</td>
					<td><span class="history-strength-badge" style="--score-color:${band.color}">${escapeHtml(entry.strength)}</span></td>
					<td><span class="history-score-badge" style="--score-color:${band.color}">${escapeHtml(entry.score)}</span></td>
					<td><button type="button" class="history-delete-btn" data-id="${entry.id}" aria-label="Delete history entry from ${escapeHtml(formatDate(entry.created_at))}">&times;</button></td>
				`;
				dom.historyTableBody.appendChild(row);
			});
		},

		_renderStatistics(statistics) {
			if (dom.statTotal) dom.statTotal.textContent = statistics.total_passwords ?? 0;
			if (dom.statAverage) dom.statAverage.textContent = (statistics.average_score ?? 0).toFixed ? statistics.average_score.toFixed(1) : statistics.average_score;
			if (dom.statReuse) dom.statReuse.textContent = statistics.reuse_attempts ?? 0;
			if (dom.statStrong) dom.statStrong.textContent = `${statistics.strong_percentage ?? 0}%`;
			if (dom.statWeak) dom.statWeak.textContent = `${statistics.weak_percentage ?? 0}%`;

			const strongPercent = Number(statistics.strong_percentage) || 0;
			const weakPercent = Number(statistics.weak_percentage) || 0;

			if (dom.chartFillStrong) dom.chartFillStrong.style.width = `${Math.min(100, strongPercent)}%`;
			if (dom.chartFillWeak) dom.chartFillWeak.style.width = `${Math.min(100, weakPercent)}%`;
			if (dom.chartValueStrong) dom.chartValueStrong.textContent = `${strongPercent}%`;
			if (dom.chartValueWeak) dom.chartValueWeak.textContent = `${weakPercent}%`;
		},

		async deleteEntry(id) {
			if (!id) return;

			try {
				const result = await requestJSON(`${CONFIG.endpoints.history}/${id}`, { method: 'DELETE' });
				Toast.success(result.message || 'Entry deleted.');
				this.refresh();
			} catch (error) {
				Toast.error(error.message || 'Could not delete this entry.');
			}
		},

		async clearAll() {
			const confirmed = window.confirm('Clear the entire password history? This cannot be undone.');
			if (!confirmed) return;

			setButtonLoading(dom.clearHistoryBtn, true, 'Clearing\u2026');

			try {
				const result = await requestJSON(CONFIG.endpoints.history, { method: 'DELETE' });
				Toast.success(result.message || 'History cleared.');
				this.refresh();
			} catch (error) {
				Toast.error(error.message || 'Could not clear history.');
			} finally {
				setButtonLoading(dom.clearHistoryBtn, false);
			}
		},

		/**
		 * Triggers a file download from GET /report?format=json|pdf by
		 * navigating a throwaway link element to it. Flask's
		 * send_file(as_attachment=True) sets Content-Disposition so the
		 * browser downloads the file rather than navigating away.
		 */
		exportReport(format) {
			const link = document.createElement('a');
			link.href = `${CONFIG.endpoints.report}?format=${encodeURIComponent(format)}`;
			link.rel = 'noopener';
			document.body.appendChild(link);
			link.click();
			link.remove();
			Toast.success(`Preparing your ${format.toUpperCase()} report\u2026`);
		}
	};


	/* ============================================================
	   12. FLOATING PARTICLES (ambient canvas animation)
	   ============================================================ */
	class ParticleField {
		constructor(canvas) {
			this.canvas = canvas;
			this.ctx = canvas.getContext('2d');
			this.particles = [];
			this.rafId = null;
			this.reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
			this.colors = ['0, 224, 255', '157, 63, 255', '255, 38, 120'];

			this._resize = this._resize.bind(this);
			this._tick = this._tick.bind(this);
		}

		init() {
			if (!this.canvas || !this.ctx) return;

			this._resize();
			window.addEventListener('resize', this._resize);
			this._populate();

			if (this.reduceMotion) {
				this._drawStatic();
			} else {
				this.rafId = requestAnimationFrame(this._tick);
			}
		}

		_resize() {
			const dpr = window.devicePixelRatio || 1;
			this.width = window.innerWidth;
			this.height = window.innerHeight;
			this.canvas.width = this.width * dpr;
			this.canvas.height = this.height * dpr;
			this.canvas.style.width = `${this.width}px`;
			this.canvas.style.height = `${this.height}px`;
			this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
		}

		_populate() {
			// Scale particle count gently with viewport area, capped for performance.
			const count = Math.min(70, Math.round((this.width * this.height) / 22000));
			this.particles = Array.from({ length: count }, () => this._createParticle());
		}

		_createParticle() {
			return {
				x: Math.random() * this.width,
				y: Math.random() * this.height,
				radius: 0.6 + Math.random() * 1.8,
				speedX: (Math.random() - 0.5) * 0.18,
				speedY: -0.05 - Math.random() * 0.22,
				opacity: 0.15 + Math.random() * 0.5,
				color: this.colors[Math.floor(Math.random() * this.colors.length)]
			};
		}

		_tick() {
			this.ctx.clearRect(0, 0, this.width, this.height);

			this.particles.forEach((particle) => {
				particle.x += particle.speedX;
				particle.y += particle.speedY;

				// Wrap particles back into view from the opposite edge.
				if (particle.y < -10) particle.y = this.height + 10;
				if (particle.x < -10) particle.x = this.width + 10;
				if (particle.x > this.width + 10) particle.x = -10;

				this.ctx.beginPath();
				this.ctx.arc(particle.x, particle.y, particle.radius, 0, Math.PI * 2);
				this.ctx.fillStyle = `rgba(${particle.color}, ${particle.opacity})`;
				this.ctx.fill();
			});

			this.rafId = requestAnimationFrame(this._tick);
		}

		_drawStatic() {
			// Reduced-motion fallback: draw one still frame, no animation loop.
			this.ctx.clearRect(0, 0, this.width, this.height);
			this.particles.forEach((particle) => {
				this.ctx.beginPath();
				this.ctx.arc(particle.x, particle.y, particle.radius, 0, Math.PI * 2);
				this.ctx.fillStyle = `rgba(${particle.color}, ${particle.opacity})`;
				this.ctx.fill();
			});
		}
	}


	/* ============================================================
	   13. THEME / APP INITIALIZATION
	   ============================================================ */
	function initTheme() {
		injectRuntimeStyles();
		Gauge.reset();
	}

	function init() {
		initTheme();
		Nav.init();
		initPasswordVisibilityToggle();
		Analyzer.init();
		Generator.init();
		History.init();

		if (dom.particleCanvas) {
			new ParticleField(dom.particleCanvas).init();
		}

		// Warm up History + Statistics once on load so they are not
		// empty the first time the user navigates to those views.
		History.refresh();
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();
