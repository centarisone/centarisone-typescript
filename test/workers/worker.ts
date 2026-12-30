import { PendingSignIns, Sealer, Verifier, WebClient } from '../../src/index.js';

type Env = { ISSUER: string; CLIENT_ID: string; CLIENT_SECRET: string; PROJECT: string };

const REDIRECT_URI = 'https://app.example.com/callback';

/** Made once and shared by all requests, as an application does. */
let shared: ReturnType<typeof newShared> | undefined;

function newShared({ ISSUER: issuer, CLIENT_ID, CLIENT_SECRET, PROJECT: projectNumber }: Env) {
  const client = {
    issuer,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    projectNumber,
    timeoutSeconds: 5
  };
  const sealer = new Sealer('a secret of the application, long enough');
  return {
    web: new WebClient({ ...client, redirectUri: REDIRECT_URI }),
    verifier: new Verifier({ issuer, projectNumber, timeoutSeconds: 5 }),
    pending: new PendingSignIns({ sealer, origin: 'https://app.example.com' })
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname, searchParams } = new URL(request.url);
    if (shared === undefined || searchParams.has('restart')) shared = newShared(env);
    const { web, verifier, pending } = shared;
    const cookies = request.headers.get('cookie');
    try {
      if (pathname === '/start') {
        const { attempt, authorizeUrl } = await web.beginLogin();
        const [cookie] = await pending.add(cookies, attempt, '/orders');
        return Response.json({ authorizeUrl, cookie });
      }
      if (pathname === '/callback') {
        const state = searchParams.get('state');
        const waiting = await pending.find(cookies, state);
        if (waiting === undefined) return new Response('no sign-in', { status: 400 });
        const callback = { code: searchParams.get('code'), state, iss: searchParams.get('iss') };
        const { idClaims, refreshToken } = await web.exchangeCode(waiting.attempt, callback);
        return Response.json({ sub: idClaims.sub, returnTo: waiting.returnTo, refreshToken });
      }
      if (pathname === '/service') {
        const { accessClaims } = await web.clientCredentials();
        return Response.json({ sub: accessClaims.sub });
      }
      const token = request.headers.get('authorization')?.slice('Bearer '.length) ?? '';
      if (pathname === '/leave') {
        const call = searchParams.has('sign-in')
          ? web.clientCredentials()
          : verifier.verifyAccessToken(token);
        call.catch(() => {});
        await new Promise((resolve) => setTimeout(resolve, 100));
        return new Response('gone');
      }
      const { sub } = await verifier.verifyAccessToken(token);
      return Response.json({ sub });
    } catch (error) {
      return new Response(String(error), { status: 500 });
    }
  }
};
