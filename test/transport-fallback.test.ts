import { EventEmitter } from "node:events";
import type { Client as RawSsh2Client } from "ssh2";
import { describe, expect, it, vi } from "vitest";
import type { ResolvedSsh2Connection } from "../src/config/ssh-config.js";
import { createSshTransport } from "../src/transport/factory.js";
import {
  Ssh2CompatibilityError,
  Ssh2ConnectionError,
  type SshRemoteClient,
} from "../src/transport/types.js";

class FakeRawSsh2Client extends EventEmitter {
  destroyed = false;
  private readonly onConnect: (client: FakeRawSsh2Client) => void;

  constructor(onConnect: (client: FakeRawSsh2Client) => void) {
    super();
    this.onConnect = onConnect;
  }

  connect(): void {
    this.onConnect(this);
  }

  destroy(): void {
    this.destroyed = true;
  }

  end(): void {
    this.destroyed = true;
  }
}

function makeResolved(readyTimeout = 10_000): ResolvedSsh2Connection {
  return {
    config: {
      host: "172.18.0.93",
      port: 22,
      username: "root",
      readyTimeout,
    },
    hostLabel: "root@172.18.0.93:22",
    username: "root",
    host: "172.18.0.93",
    port: 22,
    warnings: [],
    verification: {},
  };
}

function makeFakeOpenSsh(): {
  client: SshRemoteClient;
  connectSpy: ReturnType<typeof vi.fn>;
} {
  const connectSpy = vi.fn(async () => {});
  const client: SshRemoteClient = {
    options: { target: "root@172.18.0.93" },
    transport: "openssh",
    reusesConnection: false,
    isConnected: () => true,
    connect: connectSpy,
    run: vi.fn(),
    runChecked: vi.fn(),
    dispose: vi.fn(async () => {}),
  };
  return { client, connectSpy };
}

describe("ssh2 direct-connection fallback policy", () => {
  it("does NOT fall back to OpenSSH on direct TCP socket errors (ETIMEDOUT / ECONNREFUSED / EHOSTUNREACH / DNS)", async () => {
    const cases: Array<Error & { level?: string; code?: string }> = [
      Object.assign(new Error("connect ETIMEDOUT 172.18.0.93:22"), {
        level: "client-socket",
        code: "ETIMEDOUT",
      }),
      Object.assign(new Error("connect ECONNREFUSED 172.18.0.93:22"), {
        level: "client-socket",
        code: "ECONNREFUSED",
      }),
      Object.assign(new Error("connect EHOSTUNREACH 172.18.0.93:22"), {
        code: "EHOSTUNREACH",
      }),
      Object.assign(new Error("getaddrinfo ENOTFOUND dead.example.invalid"), {
        level: "client-dns",
        code: "ENOTFOUND",
      }),
      Object.assign(new Error("Timed out while waiting for handshake"), {
        level: "client-timeout",
      }),
    ];

    for (const simulatedErr of cases) {
      const openSsh = makeFakeOpenSsh();
      const createOpenSsh = vi.fn(() => openSsh.client);
      const transport = createSshTransport(
        { target: "root@172.18.0.93" },
        {
          preference: "auto",
          createOpenSsh,
          ssh2Dependencies: {
            resolveConnection: async () => makeResolved(),
            createClient: () =>
              new FakeRawSsh2Client((client) => {
                queueMicrotask(() => client.emit("error", simulatedErr));
              }) as unknown as RawSsh2Client,
          },
        },
      );

      let caught: unknown;
      try {
        await transport.connect();
      } catch (err) {
        caught = err;
      } finally {
        await transport.dispose();
      }

      expect(caught).toBeInstanceOf(Ssh2ConnectionError);
      expect((caught as Ssh2ConnectionError).noFallback).toBe(true);
      expect(createOpenSsh).not.toHaveBeenCalled();
      expect(openSsh.connectSpy).not.toHaveBeenCalled();
      expect(transport.transport).toBe("ssh2");
    }
  });

  it("does NOT fall back to OpenSSH when direct ssh2 setup timer expires", async () => {
    const openSsh = makeFakeOpenSsh();
    const createOpenSsh = vi.fn(() => openSsh.client);
    const transport = createSshTransport(
      { target: "root@172.18.0.93" },
      {
        preference: "auto",
        createOpenSsh,
        ssh2Dependencies: {
          // Minimum setupTimeout in Ssh2Client is 1000ms
          resolveConnection: async () => makeResolved(1_000),
          createClient: () =>
            new FakeRawSsh2Client(() => {
              // Simulate silently dropped TCP SYN (never emits ready/error/close)
            }) as unknown as RawSsh2Client,
        },
      },
    );

    let caught: unknown;
    try {
      await transport.connect();
    } catch (err) {
      caught = err;
    } finally {
      await transport.dispose();
    }

    expect(caught).toBeInstanceOf(Ssh2ConnectionError);
    expect((caught as Ssh2ConnectionError).noFallback).toBe(true);
    expect((caught as Error).message).toContain("authentication setup timed out");
    expect(createOpenSsh).not.toHaveBeenCalled();
    expect(transport.transport).toBe("ssh2");
  }, 5_000);

  it("still falls back to OpenSSH on ssh2 handshake incompatibility and unsupported directives", async () => {
    // 1. Handshake algorithm mismatch (level: "handshake")
    {
      const openSsh = makeFakeOpenSsh();
      const createOpenSsh = vi.fn(() => openSsh.client);
      const transport = createSshTransport(
        { target: "root@172.18.0.93" },
        {
          preference: "auto",
          createOpenSsh,
          ssh2Dependencies: {
            resolveConnection: async () => makeResolved(),
            createClient: () =>
              new FakeRawSsh2Client((client) => {
                queueMicrotask(() =>
                  client.emit(
                    "error",
                    Object.assign(new Error("Handshake failed: no matching key exchange algorithm"), {
                      level: "handshake",
                    }),
                  ),
                );
              }) as unknown as RawSsh2Client,
          },
        },
      );

      await transport.connect();
      expect(createOpenSsh).toHaveBeenCalledTimes(1);
      expect(openSsh.connectSpy).toHaveBeenCalledTimes(1);
      expect(transport.transport).toBe("openssh");
      expect(transport.fallbackReason).toContain("no matching key exchange algorithm");
      await transport.dispose();
    }

    // 2. Unsupported OpenSSH config directive (Ssh2CompatibilityError)
    {
      const openSsh = makeFakeOpenSsh();
      const createOpenSsh = vi.fn(() => openSsh.client);
      const transport = createSshTransport(
        { target: "root@172.18.0.93" },
        {
          preference: "auto",
          createOpenSsh,
          ssh2Dependencies: {
            resolveConnection: async () => {
              throw new Ssh2CompatibilityError(
                "ssh2 does not support CertificateFile",
                ["CertificateFile"],
              );
            },
          },
        },
      );

      await transport.connect();
      expect(createOpenSsh).toHaveBeenCalledTimes(1);
      expect(transport.transport).toBe("openssh");
      await transport.dispose();
    }
  });

  it("does NOT fall back to OpenSSH on auth failures or unknown/revoked host keys", async () => {
    // Auth failure
    {
      const openSsh = makeFakeOpenSsh();
      const createOpenSsh = vi.fn(() => openSsh.client);
      const transport = createSshTransport(
        { target: "root@172.18.0.94" },
        {
          preference: "auto",
          createOpenSsh,
          ssh2Dependencies: {
            resolveConnection: async () => makeResolved(),
            createClient: () =>
              new FakeRawSsh2Client((client) => {
                queueMicrotask(() =>
                  client.emit(
                    "error",
                    Object.assign(new Error("All configured authentication methods failed"), {
                      level: "client-authentication",
                    }),
                  ),
                );
              }) as unknown as RawSsh2Client,
          },
        },
      );

      await expect(transport.connect()).rejects.toThrow(/All configured authentication methods failed/);
      expect(createOpenSsh).not.toHaveBeenCalled();
      await transport.dispose();
    }

    // Unknown host key
    {
      const openSsh = makeFakeOpenSsh();
      const createOpenSsh = vi.fn(() => openSsh.client);
      const transport = createSshTransport(
        { target: "root@172.18.0.94" },
        {
          preference: "auto",
          createOpenSsh,
          ssh2Dependencies: {
            resolveConnection: async () => {
              throw new Ssh2CompatibilityError("Unknown host key", ["unknown host key"]);
            },
          },
        },
      );

      await expect(transport.connect()).rejects.toThrow(/Unknown host key/);
      expect(createOpenSsh).not.toHaveBeenCalled();
      await transport.dispose();
    }
  });
});
