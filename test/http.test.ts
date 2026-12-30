import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { UnavailableError, UnexpectedAnswerError } from '../src/index.js';
import { Http } from '../src/http.js';

let server: Server | undefined;

async function serve(listener: RequestListener): Promise<string> {
  const started = createServer(listener);
  server = started;
  await new Promise<void>((resolve) => started.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(started.address() as AddressInfo).port}/`;
}

afterEach(async () => {
  const stopping = server;
  server = undefined;
  stopping?.closeAllConnections();
  await new Promise((resolve) => (stopping === undefined ? resolve(undefined) : stopping.close(resolve)));
});

const post = (url: string, http = new Http({ timeoutSeconds: 0.2 })) =>
  http.postForm(url, 'Basic x', { code: 'c' });

describe('the network of Node', () => {
  it('follows no redirect', async () => {
    let count = 0;
    const url = await serve((_, response) => {
      count += 1;
      response.writeHead(307, { location: '/again' }).end();
    });
    expect(await post(url)).toEqual({ status: 307, body: '' });
    expect(count).toBe(1);
  });

  it('gives up on an answer that never ends', async () => {
    let count = 0;
    const url = await serve((_, response) => {
      count += 1;
      const timer = setInterval(() => response.write(' '), 20);
      response.on('close', () => clearInterval(timer));
    });
    await expect(post(url)).rejects.toMatchObject({ name: 'UnavailableError', requestSent: true });
    expect(count).toBe(1);
  });

  it('gives up on a server that says nothing', async () => {
    const url = await serve(() => {});
    await expect(post(url)).rejects.toThrow(UnavailableError);
  });

  it('sends once when the connection drops', async () => {
    let count = 0;
    const url = await serve((request) => {
      count += 1;
      request.socket.destroy();
    });
    await expect(post(url)).rejects.toMatchObject({ requestSent: true });
    expect(count).toBe(1);
  });

  it('knows that nothing went out when nobody listens', async () => {
    const url = await serve(() => {});
    await new Promise((resolve) => server?.close(resolve));
    server = undefined;
    await expect(post(url)).rejects.toMatchObject({ requestSent: false });
  });

  it('refuses an answer over 1 MiB', async () => {
    const url = await serve((_, response) => response.end('x'.repeat(1024 * 1024 + 1)));
    await expect(post(url, new Http({}))).rejects.toThrow(UnexpectedAnswerError);
  });
});
