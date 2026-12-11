'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('http');
const util = require('util');

const piiMasker = require('../../pii-masker');
const { maskValue } = require('../../pii-masker/src/mask');

// Synthetic dictionary, same shape as the mdm.enums PII_Data doc.
const dictionary = {
	_id: 'PII_Data',
	enumItems: [
		{ kind: 'field', fieldName: 'name', start: 2, end: 2 },
		{ kind: 'field', fieldName: 'accountNumber', start: 2, end: 2 },
		{ kind: 'field', fieldName: 'email', start: 1, end: 1 },
		{ kind: 'field', fieldName: 'password', replaceWith: '[REDACTED]' },
		{ kind: 'pattern', id: 'mobile', pattern: '\\b[6-9]\\d{9}\\b', flags: 'g', start: 2, end: 4, priority: 10 },
		{ kind: 'pattern', id: 'pan', pattern: '\\b[a-z]{5}\\d{4}[a-z]\\b', flags: 'i', start: 2, end: 1 },
		{ kind: 'allow', key: 'dealId' }
	]
};

const ACCOUNT = 'AC99887766';
const MASKED_ACCOUNT = 'ACXXXXXX66';
const MOBILE = '9876543210';
const MASKED_MOBILE = '98XXXX3210';

// Stand-ins for a mongodb ObjectId and a mongoose document, so the tests need no database
// driver: like the real ones, they are class instances that serialise through toJSON().
class FakeObjectId {
	constructor(hex) { this.hex = hex; }
	toHexString() { return this.hex; }
	toString() { return this.hex; }
	toJSON() { return this.hex; }
}

class FakeDocument {
	constructor(fields) { Object.defineProperty(this, '_doc', { value: { ...fields } }); }
	toJSON() { return { ...this._doc }; }
}

let server;

before(async () => {
	server = http.createServer((req, res) => {
		res.setHeader('content-type', 'application/json');
		res.end(JSON.stringify(dictionary));
	});
	await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
	await piiMasker.initFromApi({ apiUrl: `http://127.0.0.1:${server.address().port}/enums/PII_Data`, enabled: true, maskChar: 'X' });
});

after(() => server.close());

// Behaviour that worked before the class-instance fix. Must stay the same.

test('plain object fields are masked', () => {
	assert.deepStrictEqual(
		maskValue({ name: 'Test User', accountNumber: ACCOUNT, email: 'test.user@example.com', password: 'secret', amount: 10 }),
		{ name: 'TeXXXXXer', accountNumber: MASKED_ACCOUNT, email: 'tXXXXXXXr@eXXXXXXXXXm', password: '[REDACTED]', amount: 10 }
	);
});

test('nested objects and arrays are masked', () => {
	assert.deepStrictEqual(
		maskValue({ deal: { parties: [{ name: 'Alpha Person', accountNumber: ACCOUNT }], amount: 5 } }),
		{ deal: { parties: [{ name: 'AlXXXXXXXXon', accountNumber: MASKED_ACCOUNT }], amount: 5 } }
	);
});

test('JSON strings are parsed, masked and re-serialised', () => {
	assert.strictEqual(maskValue(JSON.stringify({ accountNumber: ACCOUNT, x: 1 })), `{"accountNumber":"${MASKED_ACCOUNT}","x":1}`);
});

test('free text is masked by patterns', () => {
	assert.strictEqual(maskValue(`call me on ${MOBILE} please`), `call me on ${MASKED_MOBILE} please`);
});

test('safe keys are left alone', () => {
	assert.deepStrictEqual(maskValue({ dealId: MOBILE }), { dealId: MOBILE });
});

test('circular references become [CIRCULAR]', () => {
	const circular = { name: 'Test User' };
	circular.self = circular;
	assert.deepStrictEqual(maskValue(circular), { name: 'TeXXXXXer', self: '[CIRCULAR]' });
});

test('primitives, Date and Buffer pass through unchanged', () => {
	const date = new Date('2026-01-02T03:04:05Z');
	const buffer = Buffer.from('hello');
	assert.strictEqual(maskValue(date), date);
	assert.strictEqual(maskValue(buffer), buffer);
	assert.strictEqual(maskValue(42), 42);
	assert.strictEqual(maskValue(null), null);
});

test('plain objects still print as [object Object] in string concatenation', () => {
	assert.strictEqual(`${maskValue({ a: 1 })}`, '[object Object]');
});

test('masker() wraps level methods once and masks every argument', () => {
	const calls = [];
	const logger = { info: (...args) => calls.push(args), other: () => 'untouched' };
	piiMasker.masker(logger);
	assert.strictEqual(piiMasker.masker(logger), logger);
	logger.info('payload', { accountNumber: ACCOUNT }, `mobile ${MOBILE}`);
	assert.deepStrictEqual(calls, [['payload', { accountNumber: MASKED_ACCOUNT }, `mobile ${MASKED_MOBILE}`]]);
	assert.strictEqual(logger.other(), 'untouched');
});

// Class instances and errors. These printed as "[object Object]" or {} before the fix.

test('ObjectId keeps its hex form', () => {
	const id = new FakeObjectId('65a1b2c3d4e5f60718293a4b');
	assert.strictEqual(`${maskValue(id)}`, '65a1b2c3d4e5f60718293a4b');
	assert.strictEqual(JSON.stringify(maskValue({ _id: id })), '{"_id":"65a1b2c3d4e5f60718293a4b"}');
});

test('mongoose documents are masked through toJSON and stay readable', () => {
	const doc = new FakeDocument({ _id: new FakeObjectId('65a1b2c3d4e5f60718293a4b'), name: 'Test User', accountNumber: ACCOUNT, dealId: 'D-1' });
	const masked = maskValue(doc);
	const expected = { name: 'TeXXXXXer', accountNumber: MASKED_ACCOUNT, dealId: 'D-1', _id: '65a1b2c3d4e5f60718293a4b' };
	assert.deepStrictEqual(JSON.parse(JSON.stringify(masked)), expected);
	const text = `${masked}`;
	assert.ok(text.includes(MASKED_ACCOUNT) && text.includes('TeXXXXXer'), text);
	assert.ok(!text.includes(ACCOUNT) && !text.includes('Test User'), text);
});

test('Error stays an Error with masked message and stack', () => {
	const error = new Error(`lookup failed for ${MOBILE}`);
	error.code = 'E1';
	error.accountNumber = ACCOUNT;
	const masked = maskValue(error);

	assert.ok(masked instanceof Error);
	assert.strictEqual(`${masked}`, `Error: lookup failed for ${MASKED_MOBILE}`);
	assert.ok(masked.stack.startsWith(`Error: lookup failed for ${MASKED_MOBILE}`));
	assert.ok(!util.inspect(masked).includes(MOBILE));
	assert.strictEqual(masked.code, 'E1');
	assert.strictEqual(masked.accountNumber, MASKED_ACCOUNT);

	const json = JSON.parse(JSON.stringify(masked));
	assert.deepStrictEqual(Object.keys(json), ['name', 'message', 'stack', 'code', 'accountNumber']);
	assert.strictEqual(json.name, 'Error');
	assert.strictEqual(json.message, `lookup failed for ${MASKED_MOBILE}`);
});

test('Error subclasses keep their class', () => {
	const masked = maskValue(new TypeError(`bad ${MOBILE}`));
	assert.ok(masked instanceof TypeError);
	assert.strictEqual(`${masked}`, `TypeError: bad ${MASKED_MOBILE}`);
});

test('Error inside an array is masked and stays an Error', () => {
	const [masked] = maskValue([new Error(`failed ${MOBILE}`)]);
	assert.ok(masked instanceof Error);
	assert.strictEqual(`${masked}`, `Error: failed ${MASKED_MOBILE}`);
});

test('a pattern without the g flag still masks every match', () => {
	assert.strictEqual(maskValue('pans ABCDE1234F and PQRST5678Z'), 'pans ABXXXXXXXF and PQXXXXXXXZ');
});

test('levels the logger has switched off are not masked', () => {
	const calls = [];
	const logger = {
		isLevelEnabled: (level) => level !== 'debug',
		debug: (...args) => calls.push(['debug', args]),
		info: (...args) => calls.push(['info', args])
	};
	piiMasker.masker(logger);
	const payload = { accountNumber: ACCOUNT };
	logger.debug(payload);
	logger.info(payload);
	assert.strictEqual(calls[0][1][0], payload);
	assert.deepStrictEqual(calls[1][1][0], { accountNumber: MASKED_ACCOUNT });
});

test('a failed or empty dictionary load turns masking off', async () => {
	const apiUrl = `http://127.0.0.1:${server.address().port}/enums/PII_Data`;
	const empty = http.createServer((req, res) => res.end(JSON.stringify({ _id: 'PII_Data', enumItems: [] })));
	await new Promise((resolve) => empty.listen(0, '127.0.0.1', resolve));
	try {
		const snap = await piiMasker.initFromApi({ apiUrl: `http://127.0.0.1:${empty.address().port}/x`, enabled: true });
		assert.strictEqual(snap.enabled, false);
		await assert.rejects(piiMasker.initFromApi({ apiUrl: 'http://127.0.0.1:1/x', enabled: true, timeoutMs: 1000 }));
		const logger = { info: () => {} };
		assert.strictEqual(piiMasker.masker(logger).__piiWrapped, undefined);
		const input = { accountNumber: ACCOUNT };
		assert.strictEqual(maskValue(input), input);
	} finally {
		empty.close();
		await piiMasker.initFromApi({ apiUrl, enabled: true, maskChar: 'X' });
	}
});

test('disabled masker returns input untouched', async () => {
	const input = { accountNumber: ACCOUNT };
	await piiMasker.init({ enabled: false });
	try {
		assert.strictEqual(maskValue(input), input);
	} finally {
		await piiMasker.initFromApi({ apiUrl: `http://127.0.0.1:${server.address().port}/enums/PII_Data`, enabled: true, maskChar: 'X' });
	}
});
