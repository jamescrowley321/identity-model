// A second provider for what needs TLS: mutual TLS (RFC 8705), and clients
// that accept only https URLs, such as a FAPI 2.0 client. It also has Rich
// Authorization Requests (RFC 9396) enabled for one test type.
//
// It is its own Provider because oidc-provider fixes the issuer per instance.
// The plain HTTP provider and its metadata stay as they are.
//
// The server certificate and the client certificate registered below are made
// at start, so no private key is committed and none expires. Tests read them
// from the plain listener: GET {ISSUER}/tls-provider.

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import Provider from "oidc-provider";

const RAR_TYPE = "payment_initiation";
const RESOURCE = "urn:test:api";
const REDIRECT_URIS = ["https://client.example/callback"];

// A self-signed P-256 certificate and its key, both PEM.
function selfSignedCertificate(commonName, extension) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tls-provider-"));
  const certPath = path.join(dir, "cert.pem");
  const keyPath = path.join(dir, "key.pem");
  try {
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-nodes", "-days", "30",
        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-subj", `/CN=${commonName}`,
        "-addext", extension,
        "-keyout", keyPath,
        "-out", certPath,
      ],
      { stdio: "pipe" },
    );
    return {
      cert: fs.readFileSync(certPath, "utf8"),
      key: fs.readFileSync(keyPath, "utf8"),
    };
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
}

// The JWK that registers a certificate for self_signed_tls_client_auth
// (RFC 8705 §2.2.2).
function certificateJwk(pem) {
  const certificate = new crypto.X509Certificate(pem);
  return {
    ...certificate.publicKey.export({ format: "jwk" }),
    kid: "client-certificate",
    use: "sig",
    x5c: [certificate.raw.toString("base64")],
  };
}

function clients(clientCertificate, privateKeyJwtJwk) {
  const code = {
    grant_types: ["authorization_code"],
    response_types: ["code"],
    redirect_uris: REDIRECT_URIS,
    scope: "openid",
    // A FAPI 2.0 client accepts no RS256 ID Token.
    id_token_signed_response_alg: "ES256",
  };
  const privateKeyJwt = {
    token_endpoint_auth_method: "private_key_jwt",
    token_endpoint_auth_signing_alg: "ES256",
    jwks: { keys: [privateKeyJwtJwk] },
  };
  const mtls = {
    token_endpoint_auth_method: "self_signed_tls_client_auth",
    jwks: { keys: [certificateJwk(clientCertificate)] },
  };
  return [
    {
      // src/tests/integration/test_mtls.py
      client_id: "test-mtls",
      grant_types: ["client_credentials"],
      response_types: [],
      redirect_uris: [],
      scope: "api",
      tls_client_certificate_bound_access_tokens: true,
      ...mtls,
    },
    // The others: src/tests/integration/test_fapi_live.py
    {
      client_id: "test-fapi-certificate-bound",
      tls_client_certificate_bound_access_tokens: true,
      ...code,
      ...privateKeyJwt,
    },
    {
      client_id: "test-fapi-mtls-dpop",
      dpop_bound_access_tokens: true,
      ...code,
      ...mtls,
    },
    {
      client_id: "test-fapi-rar",
      dpop_bound_access_tokens: true,
      authorization_details_types: [RAR_TYPE],
      ...code,
      ...privateKeyJwt,
    },
  ];
}

// Clients whose access tokens are JWTs for RESOURCE. The others get opaque
// tokens, which the UserInfo endpoint accepts.
const RESOURCE_CLIENTS = ["test-mtls", "test-fapi-rar"];

/**
 * Start the HTTPS provider.
 *
 * Resolves once it listens, with the server and with the settings a test
 * client needs.
 */
export async function startTlsProvider({
  issuer,
  port,
  jwks,
  findAccount,
  privateKeyJwtJwk,
}) {
  const server = selfSignedCertificate(
    "localhost",
    "subjectAltName=DNS:localhost,IP:127.0.0.1",
  );
  const client = selfSignedCertificate(
    "test-client",
    "extendedKeyUsage=clientAuth",
  );

  const provider = new Provider(issuer, {
    clients: clients(client.cert, privateKeyJwtJwk),
    jwks,
    findAccount,
    scopes: ["openid", "api"],
    cookies: { keys: ["test-fixture-cookie-key-1"] },
    clientAuthMethods: ["private_key_jwt", "self_signed_tls_client_auth"],
    enabledJWA: {
      clientAuthSigningAlgValues: ["PS256", "ES256"],
      dPoPSigningAlgValues: ["PS256", "ES256", "EdDSA"],
      idTokenSigningAlgValues: ["RS256", "ES256"],
      requestObjectSigningAlgValues: ["PS256", "ES256"],
    },
    features: {
      clientCredentials: { enabled: true },
      devInteractions: { enabled: true },
      dPoP: { enabled: true },
      introspection: { enabled: true },
      pushedAuthorizationRequests: { enabled: true },
      requestObjects: { enabled: true },
      mTLS: {
        enabled: true,
        certificateBoundAccessTokens: true,
        selfSignedTlsClientAuth: true,
        // Node terminates TLS here, so the certificate comes from the
        // connection and never from a header.
        getCertificate: (ctx) => ctx.req.socket.getPeerX509Certificate(),
      },
      resourceIndicators: {
        enabled: true,
        defaultResource: (ctx) =>
          RESOURCE_CLIENTS.includes(ctx.oidc.client.clientId)
            ? RESOURCE
            : undefined,
        getResourceServerInfo: () => ({
          scope: "openid api",
          accessTokenFormat: "jwt",
          jwt: { sign: { alg: "ES256" } },
        }),
        useGrantedResource: () => true,
      },
      richAuthorizationRequests: {
        enabled: true,
        ack: "experimental-01",
        types: { [RAR_TYPE]: { validate() {} } },
        // Grant what was requested: these tests check what arrived.
        rarForAuthorizationCode: (ctx) => {
          const details = ctx.oidc.params.authorization_details;
          return details === undefined ? undefined : JSON.parse(details);
        },
        rarForCodeResponse: (ctx) => ctx.oidc.entities.AuthorizationCode.rar,
      },
    },
  });

  const listener = https.createServer(
    {
      key: server.key,
      cert: server.cert,
      requestCert: true,
      // Client certificates are self-signed. The provider matches them
      // against the registered one.
      rejectUnauthorized: false,
    },
    provider.callback(),
  );
  await new Promise((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(port, resolve);
  });
  console.log(`HTTPS provider listening on ${issuer} (port ${port})`);

  return {
    server: listener,
    settings: {
      issuer,
      server_certificate: server.cert,
      client_certificate: client.cert,
      client_key: client.key,
    },
  };
}
