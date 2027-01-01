import { describe, expect, it, vi } from "vite-plus/test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Operations } from "./Operations";
import { resourceType } from "./i18n";
import { createClient } from "./client";
import { clients, bytes, duration, ecosystems, resources } from "./model";
import { sample, items } from "./__tests__/fixtures";
import { recipes, validFields } from "./setup/recipes";
import { Setup } from "./setup/Setup";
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

describe("Maintenance permissions", () => {
  function render(signedIn: boolean, refresh: boolean, gc: boolean, route = "") {
    return renderToStaticMarkup(
      createElement(Operations, {
        data: {
          ...sample,
          can_gc: gc,
          routes: [{ ...sample.routes[0], can_refresh: refresh }],
        },
        client: createClient(signedIn ? "operator" : ""),
        reload: vi.fn(),
        eco: route ? "crates_io" : "",
        id: route,
      }),
    );
  }
  it("keeps anonymous operations focused on metrics", () => {
    const html = render(false, false, false);
    expect(html).toContain("Shared cache");
    expect(html).not.toMatch(/Refresh resources|Refresh history|Run collection|ref-8/);
  });
  it("does not substitute a different refresh target for a stale route", () => {
    const html = render(true, true, false, "removed");
    expect(html).toContain("Refresh is unavailable");
    expect(html).not.toContain("Review refresh");
  });
  it("offers only the actions allowed for the current token", () => {
    const read = render(true, false, false);
    expect(read).toContain("Refresh history");
    expect(read).not.toMatch(/Refresh resources|Run collection/);
    const refresh = render(true, true, false);
    expect(refresh).toContain("Review refresh");
    expect(refresh).not.toContain("Run collection");
    const gc = render(true, false, true);
    expect(gc).toContain("Run collection");
    expect(gc).not.toContain("Refresh resources");
  });
});

describe("Client instructions", () => {
  it("shows the configured endpoint separately and never substitutes a stale route", () => {
    const endpoint = "sparse+http://proxy.team.svc:8080/cache/cargo/sjtug/index/";
    const route = { ...sample.routes[0], id: "sjtug", endpoint };
    const setup = (id: string, routes = [route]) =>
      renderToStaticMarkup(
        createElement(Setup, {
          data: { ...sample, routes },
          eco: "crates_io",
          id,
          query: "",
        }),
      );
    const html = setup("sjtug");
    expect(html).toContain('aria-label="Copy Route URL"');
    expect(html).toContain("<code>" + endpoint + "</code>");
    expect(html).not.toContain("GitHub");
    expect(html).not.toContain('aria-label="Route"');
    expect(html).toContain("sjtug");
    expect(setup("missing")).not.toContain(endpoint);
    expect(setup("", [])).toContain("No client routes");
  });
  it("opens Git setup with the full repository path from the cache", () => {
    const route = sample.routes.find((r) => r.ecosystem === "git")!;
    const [name, version] = identity({
      ...items[0],
      label: {
        ecosystem: "git",
        surface: "object_mirror",
        route_id: route.id,
        resource: "org/tool.git",
      },
    });
    const query = setupLink(route, name, version).split("?")[1];
    const [opt] = recipes(route, sample, en, query);
    const fields = Object.fromEntries(opt.fields.map((f) => [f.key, f.initial]));
    expect(validFields(opt.fields, fields)).toBe(true);
    expect(opt.generate(fields)?.url).toBe(route.endpoint + "org/tool.git");
    const [bad] = recipes(route, sample, en, "repo=owner%2F..%2Ffoo.git");
    expect(validFields(bad.fields, { path: bad.fields[0].initial })).toBe(false);
  });
  it("waits for a GitHub URL before offering a clone on the selected route", () => {
    const endpoint = "https://proxy.internal/base/github/official/";
    const data = { ...sample, routes: [gh, { ...gh, id: "official", endpoint }] };
    const html = renderToStaticMarkup(
      createElement(Setup, {
        data,
        eco: "github",
        id: "official",
        query: "",
      }),
    );
    expect(html).toContain("<code>" + endpoint + "</code>");
    expect(html).not.toContain("git clone");
    expect(html).not.toContain('role="alert"');
    const result = github("https://github.com/user/project", data.routes[1])!;
    expect(result.url).toBe(endpoint + "git/user/project.git");
    expect(html).not.toContain(gh.endpoint);
  });
  it("warns about remote HTTP pip indexes without changing client trust", () => {
    const pip = sample.routes.find((r) => r.ecosystem === "pypi")!;
    const render = (base: string) =>
      renderToStaticMarkup(
        createElement(Setup, {
          data: { ...sample, routes: [{ ...pip, endpoint: base + "/pypi/default/simple/" }] },
          eco: "pypi",
          id: pip.id,
          query: "",
        }),
      );
    const html = render("http://proxy.team.svc:8080");
    expect(html).toContain("pip ignores this HTTP index by default");
    expect(html).toContain("[global]");
    expect(html).not.toContain("six==1.17.0");
    expect(html).toContain("http://proxy.team.svc:8080/pypi/default/simple/");
    expect(html).not.toContain("trusted-host");
    for (const base of [
      "https://proxy.team.svc",
      "http://localhost",
      "http://127.0.0.1:8080",
      "http://[::1]",
    ]) {
      expect(render(base)).not.toContain("pip ignores");
    }
  });
  it("offers no copyable command when the endpoint carries credentials", () => {
    const data = { ...sample, routes: [{ ...gh, endpoint: "https://user:pass@proxy.invalid/" }] };
    const html = renderToStaticMarkup(
      createElement(Setup, {
        data,
        eco: "github",
        id: gh.id,
        query: "",
      }),
    );
    expect(html).not.toContain("user:pass");
    expect(html).not.toContain('aria-label="Copy ');
    expect(html).toContain("Check the proxy endpoint");
  });
  it("covers all 20 configured ecosystems", () => {
    expect(ecosystems.length).toBe(20);
    expect(new Set(sample.routes.map((r) => r.ecosystem))).toEqual(new Set(Object.keys(clients)));
  });
  it.each(sample.routes)("generates the $ecosystem examples for this route", (r) => {
    const options = recipes(r, sample, en);
    expect(options.length).toBeGreaterThan(0);
    for (const opt of options) {
      const args = Object.fromEntries(
        opt.fields.map((f) => [f.key, f.initial || f.placeholder || ""]),
      );
      expect(validFields(opt.fields, args)).toBe(true);
      const output = opt.generate(args)!;
      expect(output.code).toContain("cache.example.org");
      if (output.url) expect(output.code).toContain(output.url);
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
    const rows = items;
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
  it("reads the same live API without a token and never submits anonymous writes", async () => {
    const network = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json({ ...sample, config_revision: 42 }))
      .mockResolvedValueOnce(Response.json({ items: [] }))
      .mockResolvedValueOnce(Response.json(["2.0.1"]));
    try {
      const reader = createClient("");
      expect(reader.signedIn).toBe(false);
      expect((await reader.summary()).config_revision).toBe(42);
      expect((await reader.inventory(new URLSearchParams({ q: "one/two" }))).items).toEqual([]);
      expect(await reader.versions(3, 14)).toEqual(["2.0.1"]);
      await expect(reader.gc()).rejects.toThrow("read-only");
      await expect(reader.refresh(gh, ["serde"])).rejects.toThrow("read-only");
      expect(network.mock.calls.map(([path]) => path)).toEqual([
        "/admin/api/overview",
        "/admin/api/cache?q=one%2Ftwo",
        "/admin/api/cache/3/14/versions",
      ]);
      for (const [, init] of network.mock.calls) {
        expect(init).toMatchObject({ method: "GET", cache: "no-store", redirect: "error" });
        expect(new Headers(init?.headers).has("Authorization")).toBe(false);
      }
    } finally {
      network.mockRestore();
    }
  });
  it("surfaces read failures instead of substituting examples", async () => {
    const network = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(null, { status: 503 }));
    try {
      await expect(createClient("").summary()).rejects.toMatchObject({ status: 503 });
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
    const example = items[0];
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
