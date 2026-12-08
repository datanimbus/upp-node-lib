'use strict';

const state = require('./state');
const { maskValue } = require('./mask');

const LEVELS = ['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'mark'];

function masker(baseLogger) {
	if (!state.config.enabled || !baseLogger || baseLogger.__piiWrapped) return baseLogger;

	for (const levelName of LEVELS) {
		if (typeof baseLogger[levelName] === 'function') {
			const originalLog = baseLogger[levelName].bind(baseLogger);
			baseLogger[levelName] = function (...logArgs) {
				// Skip masking for a level the logger will discard anyway.
				if (typeof baseLogger.isLevelEnabled === 'function' && !baseLogger.isLevelEnabled(levelName)) {
					return originalLog(...logArgs);
				}
				const maskedArgs = logArgs.map(maskValue);
				return originalLog(...maskedArgs);
			};
		}
	}

	Object.defineProperty(baseLogger, '__piiWrapped', { value: true });
	return baseLogger;
}

module.exports = { masker };
