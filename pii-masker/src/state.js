'use strict';

const state = {
	config: {
		enabled: false,
		maskChar: 'X',
		maxDepth: 8
	},
	fieldDict: Object.create(null),
	patterns: [],
	safeKeys: new Set(),
	loadedAt: null,
	loadErrors: []
};

module.exports = state;
