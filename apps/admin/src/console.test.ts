import { describe, expect, it, vi } from "vite-plus/test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Operations } from "./Operations";
import { resourceType } from "./i18n";
import { createClient } from "./client";
import { clients, bytes, duration, ecosystems, resources } from "./model";
import { sample, examplePage } from "./sample";
import { recipes, validFields } from "./setup/recipes";
import { github } from "./setup/github";
import { packageRecipe, setupLink } from "./setup/package";
import { identity } from "./cache/identity";

const en = (text: string) => text;
const gh = sample.routes.find((r) => r.ecosystem === "github")!;
it("distinguishes unavailable npm error counts from a measured zero", () => {
  const render = (metrics: typeof sample.metrics) =>
    renderToStaticMarkup(
      createElement(Operations, {
        data: { ...sample, metrics },
        client: createClient(""),
        reload: vi.fn(),
        eco: "npm",
        id: "default",
      }),
    );
  const previous = { ...sample.metrics };
  delete previous.npm_errors;
  expect(render(previous)).toContain("npm errors</dt><dd>Unavailable</dd>");
  expect(render({ ...previous, npm_errors: 0 })).toContain("npm errors</dt><dd>0</dd>");
});

describe("Client instructions", () => {
  it("covers all 20 configured ecosystems", () => {
    expect(ecosystems.length).toBe(20);
    expect(new Set(sample.routes.map((r) => r.ecosystem))).toEqual(new Set(Object.keys(clients)));
  });
  it.each(sample.routes)("generates the $ecosystem examples for this route", (r) => {
    const options = recipes(r, sample, en);
    expect(options.length).toBeGreaterThan(0);
    for (const opt of options) {
      const args = Object.fromEntries(opt.fields.map((f) => [f.key, f.initial]));
      expect(validFields(opt.fields, args)).toBe(true);
      const output = opt.generate(args)!;
      expect(output.code).toContain("cache.example.org");
      expect(output.code + output.verify).not.toMatch(/undefined|OCP-Authorization|<package>/);
      expect(output.verify).toBeTruthy();
    }
  });
  it("only shows APT forward mode with a listener", () => {
    const apt = sample.routes.find((r) => r.ecosystem === "apt")!;
    const [deb] = recipes(apt, sample, en);
    expect(
      deb.generate({
        suite: "noble",
        components: "main",
        keyring: "/usr/share/keyrings/ubuntu.gpg",
      })!.code,
    ).toContain("Signed-By: /usr/share/keyrings/ubuntu.gpg");
    expect(recipes(apt, { ...sample, apt_forward_addr: null }, en)).toHaveLength(1);
  });
  it("rejects shell substitutions and traversal in user fields", () => {
    for (const r of sample.routes.filter((r) => r.ecosystem !== "github")) {
      for (const option of recipes(r, sample, en))
        for (const field of option.fields) {
          expect(validFields([field], { [field.key]: "$(touch x)" })).toBe(false);
          expect(validFields([field], { [field.key]: "foo'; echo hello" })).toBe(false);
          if (field.key === "path")
            expect(validFields([field], { path: "one/../two" })).toBe(false);
        }
    }
  });
  it.each([
    "https://example.org/path",
    "http://github.com/foo/bar",
    "https://user:secret@github.com/org/repo",
    "https://github.com/org/repo?token=secret",
    "https://github.com:1234/org/name",
    "https://github.com/o/r/issues/2",
    "https://github.com/o/r/archive/test'file",
  ])("does not generate an unsafe GitHub command for %s", (input) => {
    expect(github(input, gh)).toBeNull();
  });
  it("offers a full GitHub archive prefix only when the route allows it", () => {
    const enabled = { ...gh, details: { ...gh.details, allow_archive_prefix: true } };
    expect(recipes(gh, sample, en)).toHaveLength(1);
    expect(
      recipes({ ...enabled, details: { allow_archive_prefix: true } }, sample, en),
    ).toHaveLength(1);
    const options = recipes(enabled, sample, en);
    expect(options).toHaveLength(2);
    expect(options[1].generate({})!.code).toBe(
      `export ASCEND_GITHUB_MIRROR_URLS='${gh.endpoint}prefix/'`,
    );
    expect(options[1].generate({})!.verify).toContain("/prefix/https://github.com/");
  });
  it("uses functional prefixes and honors shortcut allowlists", () => {
    for (const [input, expected] of [
      ["github.com/o/r", "git/o/r.git"],
      ["github.com/o/r/releases/download/v1/file.zip", "web/o/r/releases/download/v1/file.zip"],
      ["api.github.com/repos/o/r", "api/repos/o/r"],
      ["raw.githubusercontent.com/o/r/main/f", "raw/o/r/main/f"],
    ]) {
      expect(github("https://" + input, gh)!.code).toContain(gh.endpoint + expected);
    }
    const raw = "https://raw.githubusercontent.com/o/r/main/f";
    expect(github(raw, gh)!.shortcut).toContain("/url/raw.githubusercontent.com/");
    expect(github(raw, { ...gh, details: {} })!.shortcut).toBeUndefined();
  });
});
describe("Inventory and session", () => {
  it("reads archive identities and does not infer a version from an index", () => {
    const rows = examplePage(new URLSearchParams()).items;
    expect(rows.slice(0, 6).map(identity)).toEqual([
      ["serde", "1.0.228"],
      ["requests", "2.32.5"],
      ["react", "19.2.0"],
      ["golang.org/x/sys", "v0.35.0"],
      ["openssl", "3.0.13-0ubuntu3"],
      ["serde", ""],
    ]);
    expect(identity({ ...rows[0], label: null })).toEqual(["", ""]);
  });
  it("isolates sample data and prevents mutations without a token", async () => {
    const network = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected call"));
    try {
      const preview = createClient("");
      expect((await preview.summary()).can_gc).toBe(false);
      expect(
        (await preview.inventory(new URLSearchParams({ q: "1.0.228", ecosystem: "crates_io" })))
          .items,
      ).toHaveLength(1);
      await expect(preview.gc()).rejects.toThrow("read-only");
      await expect(preview.refresh(gh, ["serde"])).rejects.toThrow("read-only");
      expect(network).not.toHaveBeenCalled();
    } finally {
      network.mockRestore();
    }
  });
  it("uses admin auth without including the token in URLs", async () => {
    const network = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json(sample));
    try {
      await createClient("test-only").summary();
      expect(network).toHaveBeenCalledWith(
        "/admin/api/overview",
        expect.objectContaining({
          redirect: "error",
          cache: "no-store",
          headers: { Authorization: "Bearer test-only" },
        }),
      );
    } finally {
      network.mockRestore();
    }
  });
  it("formats counts and deduplicates job resources", () => {
    expect(bytes(4096)).toBe("4.0 KiB");
    expect(duration(7200)).toBe("2h");
    expect(resources("six, django six\nrequests")).toEqual(["six", "django", "requests"]);
  });
});

describe("Package navigation", () => {
  it.each([
    ["apk", "package", "main/busybox-extras-1.37.0-r2.apk", "busybox-extras", "1.37.0-r2"],
    ["rpm", "package", "bind-utils-9.16.23-14.el9.x86_64.rpm", "bind-utils", "9.16.23-14.el9"],
    ["pacman", "package", "linux-lts-6.12.5-2-x86_64.pkg.tar.zst", "linux-lts", "6.12.5-2"],
    ["nuget", "flat_versions", "newtonsoft.json/index.json", "newtonsoft.json", ""],
    ["pypi", "core_metadata", "six-1.17.0-py2.py3-none-any.whl.metadata", "six", "1.17.0"],
    ["npm", "packument_raw", "@types/node", "@types/node", ""],
    ["npm", "tarball", "@types/node/-/node-20.4.9.tgz", "@types/node", "20.4.9"],
  ])("identifies %s %s from the ledger path", (ecosystem, surface, resource, name, version) => {
    const example = examplePage(new URLSearchParams()).items[0];
    expect(
      identity({ ...example, label: { ecosystem, surface, resource, route_id: "demo" } }),
    ).toEqual([name, version]);
  });
  it.each(["pypi", "npm", "crates_io", "pub", "nuget"])(
    "opens a pinned %s recipe from the inventory",
    (eco) => {
      const route = sample.routes.find((r) => r.ecosystem === eco)!;
      const pkg = eco === "npm" ? "@scope/pkg" : "mypkg";
      const link = setupLink(route, pkg, "1.2.3");
      const query = link.split("?")[1];
      const [opt] = recipes(route, sample, en, query);
      const args = Object.fromEntries(opt.fields.map((f) => [f.key, f.initial]));
      expect(validFields(opt.fields, args)).toBe(true);
      expect(opt.generate(args)!.code).toContain(pkg);
      expect(opt.generate(args)!.code).toContain("1.2.3");
      expect(opt.generate(args)!.code).toContain(route.endpoint);
      const bad = packageRecipe(
        route,
        new URLSearchParams({ pkg: "x';echo secret", version: "1.2.3" }),
        en,
      )!;
      expect(
        validFields(bad.fields, Object.fromEntries(bad.fields.map((f) => [f.key, f.initial]))),
      ).toBe(false);
    },
  );
});

it("distinguishes distributions, metadata and indexes in both languages", () => {
  for (const t of [en, (_: string, zh: string) => zh]) {
    expect(
      new Set(["core_metadata", "distribution", "simple_project"].map((k) => resourceType(k, t)))
        .size,
    ).toBe(3);
  }
});

it("labels Git object mirrors separately from advertisements", () => {
  expect(resourceType("object_mirror", en)).toBe("Git object mirror");
  expect(resourceType("object_mirror", (_, zh) => zh)).toBe("Git 对象镜像");
  expect(resourceType("info_refs", en)).toBe("Git references");
});
