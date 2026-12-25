import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import test from 'node:test';
import { handler } from '../build/handler.js';

test('the rendered page has a single document root for hydration', async (t) => {
	const server = createServer(handler);
	server.listen(0, '127.0.0.1');
	await once(server, 'listening');
	t.after(() => server.close());

	const response = await fetch(`http://127.0.0.1:${server.address().port}/`);
	assert.equal(response.status, 200);
	const html = await response.text();
	assert.equal(html.match(/<html\b/gi)?.length, 1);
});
