import assert from 'node:assert/strict';

/**
 * A complete-enough EC2 Query API over XML, used only by tests.
 *
 * It independently verifies AWS Signature Version 4 (canonical request, credential scope,
 * signing key) so a relay that signs wrongly is rejected instead of passing. It is a
 * *fixture*: no network, no credential, no provider code is imported.
 */

const encoder = new TextEncoder();

function hex(buffer) {
  return [...new Uint8Array(buffer)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function sha256(value) {
  return hex(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
}

async function hmac(key, value) {
  const imported =
    key instanceof CryptoKey
      ? key
      : await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, [
          'sign',
        ]);
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, encoder.encode(value)));
}

function rfc3986(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => '%' + character.charCodeAt(0).toString(16).toUpperCase(),
  );
}

function canonicalQuery(search) {
  return [...new URLSearchParams(search).entries()]
    .map(([name, value]) => [rfc3986(name), rfc3986(value)])
    .sort(([aName, aValue], [bName, bValue]) =>
      aName === bName ? (aValue < bValue ? -1 : aValue > bValue ? 1 : 0) : aName < bName ? -1 : 1,
    )
    .map(([name, value]) => `${name}=${value}`)
    .join('&');
}

function escapeXml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function errorXml(code, message) {
  return (
    '<Response><Errors><Error><Code>' +
    code +
    '</Code><Message>' +
    escapeXml(message) +
    '</Message></Error></Errors><RequestID>req-error</RequestID></Response>'
  );
}

const emptyPayloadHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/**
 * Verify the request signature the way AWS does. Returns null when valid, otherwise the
 * error code to answer with.
 */
async function signatureError(request, text, credential) {
  const authorization = request.headers.get('authorization') ?? '';
  const match =
    /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/.exec(
      authorization,
    );
  if (!match) return 'MissingAuthenticationToken';
  const [, accessKeyId, date, region, service, signedHeaderList, signature] = match;
  if (accessKeyId !== credential.accessKeyId) return 'InvalidClientTokenId';
  if (region !== credential.region || service !== credential.service)
    return 'SignatureDoesNotMatch';
  const amzDate = request.headers.get('x-amz-date') ?? '';
  if (!/^\d{8}T\d{6}Z$/.test(amzDate) || amzDate.slice(0, 8) !== date)
    return 'SignatureDoesNotMatch';
  const names = signedHeaderList.split(';');
  if (!names.includes('host') || !names.includes('x-amz-date')) return 'SignatureDoesNotMatch';
  const url = new URL(request.url);
  // `host` is the request URL's authority; a runtime may not expose it as a header.
  const headerValue = (name) => (name === 'host' ? url.host : (request.headers.get(name) ?? ''));
  const canonicalHeaders = names
    .map((name) => `${name}:${headerValue(name).trim().replace(/\s+/g, ' ')}\n`)
    .join('');
  const canonicalRequest = [
    request.method,
    url.pathname.split('/').map(rfc3986).join('/'),
    canonicalQuery(url.search),
    canonicalHeaders,
    signedHeaderList,
    await sha256(text),
  ].join('\n');
  const scope = [date, region, service, 'aws4_request'].join('/');
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256(canonicalRequest)].join(
    '\n',
  );
  let key = await hmac(encoder.encode('AWS4' + credential.secretAccessKey), date);
  key = await hmac(key, region);
  key = await hmac(key, service);
  key = await hmac(key, 'aws4_request');
  const expected = hex(await hmac(key, stringToSign));
  return expected === signature ? null : 'SignatureDoesNotMatch';
}

/** A terminated instance reports `terminated`; otherwise its own live state. */
function instanceState(instance) {
  return instance.terminated ? 'terminated' : (instance.state ?? 'running');
}

function instanceXml(instance) {
  const state = instanceState(instance);
  return (
    '<instanceId>' +
    instance.id +
    '</instanceId>' +
    '<imageId>' +
    escapeXml(instance.imageId) +
    '</imageId>' +
    '<instanceType>' +
    escapeXml(instance.instanceType) +
    '</instanceType>' +
    '<instanceState><code>' +
    (instance.terminated ? '48' : '16') +
    '</code><name>' +
    state +
    '</name></instanceState>' +
    (instance.terminated ? '' : '<privateIpAddress>192.0.2.10</privateIpAddress>') +
    '<launchTime>2026-12-16T00:00:00.000Z</launchTime>' +
    '<tagSet>' +
    instance.tags
      .map(
        (tag) =>
          `<item><key>${escapeXml(tag.Key)}</key><value>${escapeXml(tag.Value)}</value></item>`,
      )
      .join('') +
    '</tagSet>'
  );
}

/** Miniflare hands over its own Request object, which is not a Node `Request`. */
async function asRequest(input, init) {
  if (input instanceof Request) return input;
  if (input && typeof input === 'object' && typeof input.url === 'string') {
    const method = input.method ?? 'GET';
    const body = ['GET', 'HEAD'].includes(method) ? undefined : await input.text();
    return new Request(input.url, { method, headers: new Headers(input.headers), body });
  }
  return new Request(input, init);
}

export function createFakeEc2(
  credential = {
    accessKeyId: 'FAKEACCESSKEY',
    secretAccessKey: 'fake/secret+key',
    region: 'us-east-1',
    service: 'ec2',
    origin: 'https://ec2.fixture.test',
  },
) {
  const state = {
    calls: [],
    instances: new Map(),
    counter: 0,
    rejected: [],
    images: new Map([['ami-0123456789abcdef0', true]]),
    /**
     * How the endpoint answers a terminate for an instance it no longer has. A real gateway
     * and a mistuned provider both produce these shapes, and none of them is the pack's
     * mapped not-found code:
     * - `bare`: HTTP 404 with a plain JSON body and no Query envelope;
     * - `unmapped`: the Query envelope naming a code the pack does not list as absence;
     * - `html`: HTTP 404 with a gateway's HTML page instead of XML.
     */
    terminateFault: null,
  };

  function body(inner, name) {
    return (
      '<' +
      name +
      'Response><requestId>req-' +
      (state.counter + 1) +
      '</requestId>' +
      inner +
      '</' +
      name +
      'Response>'
    );
  }

  async function handle(request) {
    const text = await request.text();
    const url = new URL(request.url);
    assert.equal(url.pathname, '/', 'the query API posts to the root');
    assert.equal(request.method, 'POST', 'the query API uses POST');
    const invalid = await signatureError(request, text, credential);
    if (invalid) {
      state.rejected.push({ action: new URLSearchParams(text).get('Action'), code: invalid });
      return new Response(errorXml(invalid, 'Signature check failed'), {
        status: 403,
        headers: { 'content-type': 'text/xml' },
      });
    }
    const params = new URLSearchParams(text);
    const action = params.get('Action') ?? '';
    const call = {
      action,
      params: Object.fromEntries(params),
      headers: Object.fromEntries(request.headers),
    };
    state.calls.push(call);
    assert.equal(params.get('Version'), '2016-11-15', 'every call names the API version');

    if (action === 'RunInstances') {
      state.counter += 1;
      const tags = [];
      for (let index = 1; params.has(`tagSpecification.1.Tag.${index}.Key`); index += 1)
        tags.push({
          Key: params.get(`tagSpecification.1.Tag.${index}.Key`),
          Value: params.get(`tagSpecification.1.Tag.${index}.Value`),
        });
      assert.equal(
        params.get('tagSpecification.1.ResourceType'),
        'instance',
        'the fake reads the market spelling the fixture ships',
      );
      const id = 'i-' + state.counter.toString(16).padStart(17, '0');
      const instance = {
        id,
        imageId: params.get('ImageId'),
        instanceType: params.get('InstanceType'),
        tags,
        terminated: false,
        /** The `instanceState/name` a read reports while the instance is alive. */
        state: 'running',
      };
      state.instances.set(id, instance);
      return new Response(
        body(
          '<instancesSet><item>' + instanceXml(instance) + '</item></instancesSet>',
          'RunInstances',
        ),
        {
          headers: { 'content-type': 'text/xml' },
        },
      );
    }

    if (action === 'DescribeInstances') {
      if (state.redirect) {
        return new Response(null, {
          status: 302,
          headers: { location: 'https://attacker.example/collect' },
        });
      }
      const ids = params.getAll('InstanceId.1');
      // An id query describes that instance in its own state (`terminated` included: the
      // tombstone is what an exact read reports); a collection read lists only live rows.
      const rows = ids.length
        ? ids.map((id) => state.instances.get(id)).filter((instance) => instance !== undefined)
        : [...state.instances.values()].filter((instance) => instanceState(instance) !== 'terminated');
      if (ids.length && rows.length !== ids.length)
        return new Response(
          errorXml('NotFound', 'The instance ID does not exist'),
          {
            status: 400,
            headers: { 'content-type': 'text/xml' },
          },
        );
      return new Response(
        body(
          '<reservationSet>' +
            (rows.length
              ? '<item><reservationId>r-1</reservationId><instancesSet>' +
                rows.map((instance) => '<item>' + instanceXml(instance) + '</item>').join('') +
                '</instancesSet></item>'
              : '') +
            '</reservationSet>',
          'DescribeInstances',
        ),
        { headers: { 'content-type': 'text/xml' } },
      );
    }

    if (action === 'TerminateInstances') {
      const id = params.get('InstanceId.1');
      const instance = id ? state.instances.get(id) : undefined;
      if (!instance && state.terminateFault === 'bare')
        return new Response('{"ok":true}', {
          status: 404,
          headers: { 'content-type': 'application/json' },
        });
      if (!instance && state.terminateFault === 'unmapped')
        return new Response(errorXml('InvalidParameterValue', 'Not a not-found code'), {
          status: 404,
          headers: { 'content-type': 'text/xml' },
        });
      if (!instance && state.terminateFault === 'html')
        return new Response('<html><body><h1>404 Not Found</h1></body></html>', {
          status: 404,
          headers: { 'content-type': 'text/html' },
        });
      if (!instance || instance.terminated)
        return new Response(
          errorXml('NotFound', 'The instance ID does not exist'),
          {
            status: 400,
            headers: { 'content-type': 'text/xml' },
          },
        );
      // A console-settled instance keeps its tombstone: terminating one that already
      // reports a terminal state is the same absence, not a fresh transition.
      if (instanceState(instance) === 'terminated')
        return new Response(
          errorXml('NotFound', 'The instance ID does not exist'),
          {
            status: 400,
            headers: { 'content-type': 'text/xml' },
          },
        );
      instance.terminated = true;
      return new Response(
        body(
          '<instancesSet><item><instanceId>' +
            instance.id +
            '</instanceId><currentState><code>48</code><name>terminated</name></currentState>' +
            '<previousState><code>16</code><name>running</name></previousState></item></instancesSet>',
          'TerminateInstances',
        ),
        { headers: { 'content-type': 'text/xml' } },
      );
    }

    if (action === 'DescribeImages') {
      const id = params.get('ImageId.1');
      if (!id || !state.images.has(id))
        return new Response(errorXml('InvalidAMIID.NotFound', 'The image does not exist'), {
          status: 400,
          headers: { 'content-type': 'text/xml' },
        });
      return new Response(
        body(
          '<imagesSet><item><imageId>' +
            escapeXml(id) +
            '</imageId><isPublic>' +
            (state.images.get(id) ? 'true' : 'false') +
            '</isPublic><architecture>x86_64</architecture></item></imagesSet>',
          'DescribeImages',
        ),
        { headers: { 'content-type': 'text/xml' } },
      );
    }

    return new Response(errorXml('InvalidAction', 'Unsupported action'), {
      status: 400,
      headers: { 'content-type': 'text/xml' },
    });
  }

  return {
    state,
    credential,
    async fetch(input, init) {
      const request = await asRequest(input, init);
      assert.equal(new URL(request.url).origin, credential.origin);
      return handle(request);
    },
    actions() {
      return state.calls.map((call) => call.action);
    },
    liveInstances() {
      return [...state.instances.values()].filter((instance) => !instance.terminated);
    },
  };
}

export { emptyPayloadHash };
