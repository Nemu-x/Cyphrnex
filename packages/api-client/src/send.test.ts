import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { errorCode } from './errors.ts';
import { createSender } from './send.ts';

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

const html = () => new Response('<html>429 Too Many Requests</html>', { status: 429 });

it('waits when the web server limits the number of requests', async () => {
  const answers = [html(), html(), new Response('done')];
  const transport = vi.fn(() => Promise.resolve(answers.shift() ?? new Response('again')));
  const sent = createSender({ transport }).send('POST', '/api/example', '{}');
  await vi.runAllTimersAsync();
  expect(await sent).toBe('done');
  expect(transport).toHaveBeenCalledTimes(3);
});

it('gives up at some time', async () => {
  const transport = vi.fn(() => Promise.resolve(html()));
  const sent = createSender({ transport }).send('GET', '/api/example').catch(errorCode);
  await vi.runAllTimersAsync();
  expect(await sent).toBe('tooManyAttempts');
  expect(transport).toHaveBeenCalledTimes(5);
});

it('never repeats what the API itself refused', async () => {
  const transport = vi.fn(() =>
    Promise.resolve(new Response('{"error":"tooManyAttempts"}', { status: 429 })),
  );
  const sent = createSender({ transport }).send('POST', '/api/auth/login/start', '{}');
  await expect(sent.catch(errorCode)).resolves.toBe('tooManyAttempts');
  expect(transport).toHaveBeenCalledOnce();
});
