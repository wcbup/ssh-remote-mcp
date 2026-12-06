import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { PolicyStore } from "../src/config/hosts-policy.js";
import {
  expandProxyCommandTokens,
  expandProxyJumpTokens,
  listSshConfigAliases,
  parseKnownHostSearchOutput,
  parseOpenSshConfig,
  parseProxyJump,
} from "../src/config/ssh-config.js";
import { parseSimpleCommandLine } from "../src/transport/proxy-command.js";

const tempDirs: string[] = [];
function makeTmpDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-cfg-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("ssh-config parsers", () => {
  it("parses ssh -G output and ProxyJump multi-hop entries", () => {
    const parsed = parseOpenSshConfig("hostname 10.0.0.5\nuser deploy\nport 2201\nidentityfile ~/.ssh/id_ed25519\nidentityfile ~/.ssh/id_rsa\n");
    expect(parsed.get("hostname")).toEqual(["10.0.0.5"]);
    expect(parsed.get("identityfile")).toEqual(["~/.ssh/id_ed25519", "~/.ssh/id_rsa"]);

    const jumps = parseProxyJump("jump1, admin@[2001:db8::2]:2222, ssh://ops@bastion:2200");
    expect(jumps).toHaveLength(3);
    expect(jumps[0]).toMatchObject({ host: "jump1", username: undefined, port: undefined });
    expect(jumps[1]).toMatchObject({ host: "2001:db8::2", username: "admin", port: 2222 });
    expect(jumps[2]).toMatchObject({ host: "bastion", username: "ops", port: 2200 });

    expect(
      expandProxyJumpTokens("%r@bastion-%n:%p%%", {
        host: "10.0.0.5",
        originalHost: "prod",
        port: 2222,
        username: "ops",
      }),
    ).toBe("ops@bastion-prod:2222%");

    expect(
      expandProxyCommandTokens('"C:/Program Files (x86)/cloudflared/cloudflared.exe" access ssh --hostname %h --port %p --user %r', {
        host: "ssh.example.com",
        originalHost: "hermes-server",
        port: 22,
        username: "root",
      }),
    ).toBe('"C:/Program Files (x86)/cloudflared/cloudflared.exe" access ssh --hostname ssh.example.com --port 22 --user root');

    expect(() =>
      expandProxyCommandTokens("nc %h %k", {
        host: "ssh.example.com",
        originalHost: "hermes",
        port: 22,
        username: "root",
      }),
    ).toThrow(/unsupported token %k/i);

    expect(() =>
      expandProxyCommandTokens("nc %h %p", {
        host: "bad;whoami",
        originalHost: "hermes",
        port: 22,
        username: "root",
      }),
    ).toThrow(/Invalid SSH target.*unsafe shell characters/i);

    expect(() =>
      expandProxyCommandTokens("nc %h %p", {
        host: "evil%COMSPEC%",
        originalHost: "hermes",
        port: 22,
        username: "root",
      }),
    ).toThrow(/Invalid SSH target.*unsafe shell characters/i);

    // Unused %r must not reject Windows DOMAIN\user when ProxyCommand only references %h/%p
    expect(
      expandProxyCommandTokens("nc %h %p", {
        host: "ssh.example.com",
        originalHost: "win-box",
        port: 22,
        username: "CORP\\alice",
      }),
    ).toBe("nc ssh.example.com 22");

    expect(
      parseSimpleCommandLine(
        '"C:/Program Files (x86)/cloudflared/cloudflared.exe" access ssh --hostname ssh.example.com',
        "win32",
      ),
    ).toEqual([
      "C:/Program Files (x86)/cloudflared/cloudflared.exe",
      "access",
      "ssh",
      "--hostname",
      "ssh.example.com",
    ]);
    expect(
      parseSimpleCommandLine(
        '"C:/Program Files (x86)/Google/Cloud SDK/bin/gcloud.cmd" compute start-iap-tunnel host 22',
        "win32",
      ),
    ).toBeNull();
    expect(parseSimpleCommandLine("exec nc -X connect example.com 22", "linux")).toEqual([
      "nc",
      "-X",
      "connect",
      "example.com",
      "22",
    ]);
    expect(parseSimpleCommandLine("nc -X connect -x 127.0.0.1:7897 example.com 22", "linux")).toEqual([
      "nc",
      "-X",
      "connect",
      "-x",
      "127.0.0.1:7897",
      "example.com",
      "22",
    ]);
    expect(parseSimpleCommandLine("foo | bar", "linux")).toBeNull();
    expect(parseSimpleCommandLine("HTTP_PROXY=http://127.0.0.1:7897 nc host 22", "linux")).toBeNull();
    expect(parseSimpleCommandLine('cmd /c echo %USERPROFILE%', "win32")).toBeNull();
  });

  it("parses ssh-keygen -F known_hosts output including @revoked and @cert-authority", () => {
    const out = [
      "# Host prod found: line 1",
      "prod ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKey==",
      "@revoked prod ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBadKey==",
      "@cert-authority *.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAKey==",
    ].join("\n");
    const keys = parseKnownHostSearchOutput(out);
    expect(keys.accepted.has("AAAAC3NzaC1lZDI1NTE5AAAAIGoodKey==")).toBe(true);
    expect(keys.revoked.has("AAAAC3NzaC1lZDI1NTE5AAAAIBadKey==")).toBe(true);
    expect(keys.hasCertificateAuthority).toBe(true);
  });

  it("lists concrete aliases from ~/.ssh/config including Include directives", () => {
    const dir = makeTmpDir();
    const confD = join(dir, "conf.d");
    const extraPath = join(dir, "extra.conf");
    writeFileSync(
      extraPath,
      [
        "Host prod-db",
        "  HostName 10.1.2.3",
        "  User postgres",
        "  Port 2222",
      ].join("\n"),
    );
    const mainPath = join(dir, "config");
    writeFileSync(
      mainPath,
      [
        `Include ${extraPath}`,
        "Host *",
        "  ServerAliveInterval 30",
        "Host web-1 web-2",
        "  HostName 192.0.2.10",
        "  User deploy",
        "  ProxyJump bastion",
      ].join("\n"),
    );
    void confD;
    const aliases = listSshConfigAliases(mainPath, dir);
    expect(aliases.map((a) => a.alias)).toEqual(["prod-db", "web-1", "web-2"]);
    expect(aliases[0]).toMatchObject({ alias: "prod-db", hostname: "10.1.2.3", user: "postgres", port: 2222 });
    expect(aliases[1]).toMatchObject({ alias: "web-1", proxyJump: "bastion" });
  });
});

describe("PolicyStore", () => {
  it("resolves env: credentials, readOnly policy, allow/deny lists, and redacts secrets", () => {
    const store = new PolicyStore({
      config: {
        allowHosts: ["prod-*", "staging"],
        denyHosts: ["prod-forbidden"],
        hosts: {
          "prod-ro": {
            readOnly: true,
            password: "env:TEST_PROD_PASS",
            transport: "ssh2",
          },
        },
      },
      secrets: {
        hosts: {
          "ops@staging:2201": {
            password: "super-secret-password-99",
          },
        },
      },
      env: {
        TEST_PROD_PASS: "env-secret-value-42",
        SSH_REMOTE_MCP_PASSWORD_PROD_ENV: "from-convention-env",
      },
    });

    expect(() => store.assertHostAllowed("prod-ro")).not.toThrow();
    expect(() => store.assertHostAllowed("prod-forbidden")).toThrow(/denyHosts/);
    expect(() => store.assertHostAllowed("unknown-box")).toThrow(/allowHosts/);

    expect(store.getHostPolicy({ alias: "prod-ro", username: "ops", host: "10.0.0.1", port: 22 }).readOnly).toBe(true);
    expect(
      store.getCredentials({ alias: "prod-ro", username: "ops", host: "10.0.0.1", port: 22 }).password,
    ).toBe("env-secret-value-42");
    expect(
      store.getCredentials({ alias: "staging", username: "ops", host: "staging", port: 2201 }).password,
    ).toBe("super-secret-password-99");
    expect(
      store.getCredentials({ alias: "prod-env", username: "ops", host: "10.0.0.9", port: 22 }).password,
    ).toBe("from-convention-env");

    const redacted = store.redact(
      "auth error with env-secret-value-42 and super-secret-password-99",
    );
    expect(redacted).toBe("auth error with [REDACTED] and [REDACTED]");
  });
});
