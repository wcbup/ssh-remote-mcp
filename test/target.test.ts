import { describe, expect, it } from "vitest";
import {
  parseSshTarget,
  resolveExplicitUnixPath,
  resolveExplicitWindowsPath,
  shellQuote,
} from "../src/config/target.js";

describe("parseSshTarget", () => {
  it("parses alias, user@host, host:port, user@host:port, and bracketed IPv6", () => {
    expect(parseSshTarget("devbox")).toEqual({
      raw: "devbox",
      destination: "devbox",
      host: "devbox",
      username: undefined,
      port: undefined,
    });
    expect(parseSshTarget("deploy@10.0.0.5:2201")).toEqual({
      raw: "deploy@10.0.0.5:2201",
      destination: "deploy@10.0.0.5",
      host: "10.0.0.5",
      username: "deploy",
      port: 2201,
    });
    expect(parseSshTarget("admin@[2001:db8::10]:2222")).toEqual({
      raw: "admin@[2001:db8::10]:2222",
      destination: "admin@2001:db8::10",
      host: "2001:db8::10",
      username: "admin",
      port: 2222,
    });
  });

  it("rejects option injection, whitespace, inline paths, bad ports, and unbracketed IPv6", () => {
    expect(() => parseSshTarget("")).toThrow();
    expect(() => parseSshTarget("-oProxyCommand=evil")).toThrow(/cannot start with '-'/);
    expect(() => parseSshTarget("user@-evil")).toThrow(/cannot start with '-'/);
    expect(() => parseSshTarget("host name")).toThrow(/whitespace/);
    expect(() => parseSshTarget("devbox:/srv/app")).toThrow(/Invalid port/);
    expect(() => parseSshTarget("devbox:2201:/srv/app")).toThrow(/Invalid port/);
    expect(() => parseSshTarget("devbox:0")).toThrow(/1 to 65535/);
    expect(() => parseSshTarget("devbox:70000")).toThrow(/1 to 65535/);
    expect(() => parseSshTarget("2001:db8::1")).toThrow(/brackets/);
  });
});

describe("explicit remote path resolution", () => {
  it("resolves Unix absolute and ~ paths while rejecting relative and ~user paths", () => {
    expect(resolveExplicitUnixPath("/etc/nginx/../nginx/nginx.conf", "/home/deploy")).toBe(
      "/etc/nginx/nginx.conf",
    );
    expect(resolveExplicitUnixPath("~", "/home/deploy")).toBe("/home/deploy");
    expect(resolveExplicitUnixPath("~/app/config.yaml", "/home/deploy")).toBe(
      "/home/deploy/app/config.yaml",
    );
    expect(() => resolveExplicitUnixPath("config.yaml", "/home/deploy")).toThrow(/not allowed/);
    expect(() => resolveExplicitUnixPath("./config.yaml", "/home/deploy")).toThrow(/not allowed/);
    expect(() => resolveExplicitUnixPath("~other/file", "/home/deploy")).toThrow(/not supported/);
    expect(() => resolveExplicitUnixPath("/tmp/bad\npath", "/home/deploy")).toThrow(/control/);
  });

  it("resolves Windows drive, UNC, and ~ paths while rejecting relative and drive-relative paths", () => {
    expect(resolveExplicitWindowsPath("C:\\Services\\App\\config.json", "C:\\Users\\ops")).toBe(
      "C:\\Services\\App\\config.json",
    );
    expect(resolveExplicitWindowsPath("~", "C:\\Users\\ops")).toBe("C:\\Users\\ops");
    expect(resolveExplicitWindowsPath("~/logs/app.log", "C:\\Users\\ops")).toBe(
      "C:\\Users\\ops\\logs\\app.log",
    );
    expect(resolveExplicitWindowsPath("\\\\filesrv\\share\\deploy", "C:\\Users\\ops")).toBe(
      "\\\\filesrv\\share\\deploy",
    );
    expect(() => resolveExplicitWindowsPath("relative\\file.txt", "C:\\Users\\ops")).toThrow(
      /not allowed/,
    );
    expect(() => resolveExplicitWindowsPath("C:relative.txt", "C:\\Users\\ops")).toThrow(
      /Drive-relative/,
    );
    expect(() => resolveExplicitWindowsPath("\\\\?\\C:\\file", "C:\\Users\\ops")).toThrow(
      /Device\/extended/,
    );
  });

  it("safely single-quotes POSIX shell values", () => {
    expect(shellQuote("hello 'world' $(rm -rf /)")).toBe("'hello '\\''world'\\'' $(rm -rf /)'");
    expect(() => shellQuote("bad\0val")).toThrow(/NUL/);
  });
});
