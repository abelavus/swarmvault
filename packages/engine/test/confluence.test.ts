import http from "node:http";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  type ConfluenceClientConfig,
  convertConfluenceStorageToMarkdown,
  crawlConfluenceSource,
  isConfluenceUrl,
  parseConfluenceInput,
  previewConfluenceTree,
  renderPreviewTree,
  resolveConfluenceAuth
} from "../src/confluence.js";

// ---------------------------------------------------------------------------
// Fixture server — mimics Confluence Data Center REST API v1
// ---------------------------------------------------------------------------

function confluencePageResponse(id: string, title: string, bodyHtml: string, childIds: string[] = []) {
  return {
    id,
    title,
    type: "page",
    body: { storage: { value: bodyHtml } },
    version: { number: 1 },
    children: {
      page: {
        results: childIds.map((cid) => ({ id: cid, title: `Child ${cid}` })),
        size: childIds.length
      }
    },
    _links: { webui: `/wiki/pages/viewpage.action?pageId=${id}` }
  };
}

function confluenceChildrenResponse(childIds: string[]) {
  return {
    results: childIds.map((cid) => ({ id: cid, title: `Child ${cid}` })),
    size: childIds.length,
    start: 0,
    limit: 25
  };
}

let server: http.Server;
let baseUrl: string;

// Page tree fixture:
//   1000 (root)
//   ├── 1001 (child A)
//   │   └── 1003 (grandchild)
//   └── 1002 (child B)
const PAGES: Record<string, ReturnType<typeof confluencePageResponse>> = {
  "1000": confluencePageResponse("1000", "Root Page", "<p>Root content</p>", ["1001", "1002"]),
  "1001": confluencePageResponse("1001", "Child A", "<p>Child A content</p>", ["1003"]),
  "1002": confluencePageResponse("1002", "Child B", "<p>Child B content</p>", []),
  "1003": confluencePageResponse("1003", "Grandchild", "<p>Grandchild content</p>", [])
};

beforeAll(
  () =>
    new Promise<void>((resolve) => {
      server = http.createServer((req, res) => {
        const url = new URL(req.url ?? "", `http://${req.headers.host}`);
        const auth = req.headers.authorization;
        if (auth !== "Bearer test-token") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ statusCode: 401, message: "Unauthorized" }));
          return;
        }

        // GET /wiki/rest/api/content/:id?expand=...
        const contentMatch = url.pathname.match(/^\/wiki\/rest\/api\/content\/(\d+)$/);
        if (contentMatch) {
          const page = PAGES[contentMatch[1]];
          if (page) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify(page));
            return;
          }
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ statusCode: 404, message: "Not Found" }));
          return;
        }

        // GET /wiki/rest/api/content/:id/child/page
        const childMatch = url.pathname.match(/^\/wiki\/rest\/api\/content\/(\d+)\/child\/page$/);
        if (childMatch) {
          const page = PAGES[childMatch[1]];
          const childIds = page ? page.children.page.results.map((c: { id: string }) => c.id) : [];
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(confluenceChildrenResponse(childIds)));
          return;
        }

        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ statusCode: 404, message: "Not Found" }));
      });
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        if (typeof addr === "object" && addr) {
          baseUrl = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    })
);

afterAll(
  () =>
    new Promise<void>((resolve) => {
      server.close(() => resolve());
    })
);

afterEach(() => {
  vi.unstubAllEnvs();
});

function testConfig(): ConfluenceClientConfig {
  return { baseUrl, apiKeyEnv: "TEST_CONFLUENCE_TOKEN" };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("isConfluenceUrl", () => {
  it("detects viewpage.action URLs", () => {
    expect(isConfluenceUrl("https://wiki.company.com/wiki/pages/viewpage.action?pageId=12345")).toBe(true);
  });

  it("detects display URLs", () => {
    expect(isConfluenceUrl("https://wiki.company.com/wiki/display/ENG/Architecture")).toBe(true);
  });

  it("detects rest api content URLs", () => {
    expect(isConfluenceUrl("https://wiki.company.com/wiki/rest/api/content/12345")).toBe(true);
  });

  it("detects spaces-style URLs", () => {
    expect(isConfluenceUrl("https://company.atlassian.net/wiki/spaces/ENG/pages/12345/Title")).toBe(true);
  });

  it("rejects non-Confluence URLs", () => {
    expect(isConfluenceUrl("https://docs.example.com/guide")).toBe(false);
    expect(isConfluenceUrl("https://github.com/owner/repo")).toBe(false);
  });

  it("rejects non-URL strings", () => {
    expect(isConfluenceUrl("12345")).toBe(false);
    expect(isConfluenceUrl("not a url")).toBe(false);
  });
});

describe("parseConfluenceInput", () => {
  it("parses viewpage.action URL", () => {
    const result = parseConfluenceInput("https://wiki.company.com/wiki/pages/viewpage.action?pageId=12345");
    expect(result).toEqual({ baseUrl: "https://wiki.company.com", pageId: "12345" });
  });

  it("parses rest api content URL", () => {
    const result = parseConfluenceInput("https://wiki.company.com/wiki/rest/api/content/67890");
    expect(result).toEqual({ baseUrl: "https://wiki.company.com", pageId: "67890" });
  });

  it("parses spaces-style URL", () => {
    const result = parseConfluenceInput("https://company.atlassian.net/wiki/spaces/ENG/pages/12345/Architecture");
    expect(result).toEqual({ baseUrl: "https://company.atlassian.net", pageId: "12345" });
  });

  it("parses bare page ID with config baseUrl", () => {
    const result = parseConfluenceInput("12345", "https://wiki.company.com");
    expect(result).toEqual({ baseUrl: "https://wiki.company.com", pageId: "12345" });
  });

  it("throws for bare page ID without config baseUrl", () => {
    expect(() => parseConfluenceInput("12345")).toThrow("baseUrl");
  });

  it("throws for display URLs (no page ID)", () => {
    expect(() => parseConfluenceInput("https://wiki.company.com/wiki/display/ENG/Page")).toThrow("display URLs");
  });
});

describe("resolveConfluenceAuth", () => {
  it("returns Bearer token from env var", () => {
    vi.stubEnv("MY_TOKEN", "secret-token-123");
    expect(resolveConfluenceAuth("MY_TOKEN")).toBe("Bearer secret-token-123");
  });

  it("throws when env var is not set", () => {
    expect(() => resolveConfluenceAuth("MISSING_VAR")).toThrow("MISSING_VAR");
  });
});

describe("convertConfluenceStorageToMarkdown", () => {
  it("converts basic HTML to markdown", () => {
    const html = "<h1>Title</h1><p>Hello <strong>world</strong>.</p>";
    const result = convertConfluenceStorageToMarkdown(html, "https://example.com");
    expect(result.markdown).toContain("Title");
    expect(result.markdown).toContain("**world**");
  });

  it("converts code macros to fenced code blocks", () => {
    const html = `<ac:structured-macro ac:name="code">
      <ac:parameter ac:name="language">javascript</ac:parameter>
      <ac:plain-text-body>console.log("hello");</ac:plain-text-body>
    </ac:structured-macro>`;
    const result = convertConfluenceStorageToMarkdown(html, "https://example.com");
    expect(result.markdown).toContain("console.log");
  });

  it("converts info macros to blockquotes", () => {
    const html = `<ac:structured-macro ac:name="info">
      <ac:rich-text-body><p>Important note here.</p></ac:rich-text-body>
    </ac:structured-macro>`;
    const result = convertConfluenceStorageToMarkdown(html, "https://example.com");
    expect(result.markdown).toContain("INFO");
    expect(result.markdown).toContain("Important note here");
  });

  it("removes TOC macros", () => {
    const html = `<ac:structured-macro ac:name="toc"></ac:structured-macro><p>Content</p>`;
    const result = convertConfluenceStorageToMarkdown(html, "https://example.com");
    expect(result.markdown).toContain("Content");
    expect(result.markdown).not.toContain("toc");
  });

  it("handles unknown macros gracefully", () => {
    const html = `<ac:structured-macro ac:name="custom-macro">
      <ac:rich-text-body><p>Custom content</p></ac:rich-text-body>
    </ac:structured-macro>`;
    const result = convertConfluenceStorageToMarkdown(html, "https://example.com");
    expect(result.markdown).toContain("Custom content");
  });
});

describe("fetchConfluencePage (fixture server)", () => {
  it("fetches a single page", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const { fetchConfluencePage } = await import("../src/confluence.js");
    const page = await fetchConfluencePage(config, "1000", auth);
    expect(page.pageId).toBe("1000");
    expect(page.title).toBe("Root Page");
    expect(page.bodyHtml).toContain("Root content");
    expect(page.childPageIds).toEqual(["1001", "1002"]);
  });

  it("rejects unauthorized requests", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "wrong-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const { fetchConfluencePage } = await import("../src/confluence.js");
    await expect(fetchConfluencePage(config, "1000", "Bearer wrong-token")).rejects.toThrow("401");
  });
});

describe("fetchConfluenceChildPagesRecursive (fixture server)", () => {
  it("fetches all descendant pages", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const { fetchConfluenceChildPagesRecursive } = await import("../src/confluence.js");
    const pages = await fetchConfluenceChildPagesRecursive(config, "1000", auth, 50, 5);
    expect(pages).toHaveLength(4);
    expect(pages.map((p) => p.pageId).sort()).toEqual(["1000", "1001", "1002", "1003"]);
  });

  it("respects maxPages limit", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const { fetchConfluenceChildPagesRecursive } = await import("../src/confluence.js");
    const pages = await fetchConfluenceChildPagesRecursive(config, "1000", auth, 2, 5);
    expect(pages.length).toBeLessThanOrEqual(2);
  });

  it("respects maxDepth limit", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const { fetchConfluenceChildPagesRecursive } = await import("../src/confluence.js");
    const pages = await fetchConfluenceChildPagesRecursive(config, "1000", auth, 50, 0);
    // maxDepth=0 means only the root page, no children traversal
    expect(pages).toHaveLength(1);
    expect(pages[0].pageId).toBe("1000");
  });
});

describe("previewConfluenceTree (fixture server)", () => {
  it("builds a preview tree", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const result = await previewConfluenceTree(config, "1000", auth, 50, 5);
    expect(result.totalPages).toBe(4);
    expect(result.root.title).toBe("Root Page");
    expect(result.root.children).toHaveLength(2);
    const childA = result.root.children.find((c) => c.title === "Child A");
    expect(childA?.children).toHaveLength(1);
    expect(childA?.children[0].title).toBe("Grandchild");
  });
});

describe("renderPreviewTree", () => {
  it("renders a readable tree", () => {
    const result: import("../src/types.js").ConfluencePreviewResult = {
      root: {
        pageId: "1",
        title: "Root",
        depth: 0,
        children: [
          {
            pageId: "2",
            title: "A",
            depth: 1,
            children: [{ pageId: "4", title: "A1", depth: 2, children: [] }]
          },
          { pageId: "3", title: "B", depth: 1, children: [] }
        ]
      },
      totalPages: 4
    };
    const output = renderPreviewTree(result);
    expect(output).toContain("Root (page 1)");
    expect(output).toContain("+-- A (page 2)");
    expect(output).toContain("\\-- B (page 3)");
    expect(output).toContain("A1 (page 4)");
    expect(output).toContain("Total: 4 pages");
  });
});

describe("crawlConfluenceSource (fixture server)", () => {
  it("crawls a single page (non-recursive)", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const result = await crawlConfluenceSource(config, "1000", auth, {
      recursive: false
    });
    expect(result.title).toBe("Root Page");
    expect(result.pages).toHaveLength(1);
    expect(result.pages[0].markdown).toContain("Root content");
  });

  it("crawls recursively", async () => {
    vi.stubEnv("TEST_CONFLUENCE_TOKEN", "test-token");
    vi.stubEnv("SWARMVAULT_ALLOW_PRIVATE_URLS", "1");
    const config = testConfig();
    const auth = resolveConfluenceAuth(config.apiKeyEnv);
    const result = await crawlConfluenceSource(config, "1000", auth, {
      recursive: true,
      maxPages: 50,
      maxDepth: 5
    });
    expect(result.title).toBe("Root Page");
    expect(result.pages).toHaveLength(4);
    expect(result.pages.map((p) => p.title).sort()).toEqual(["Child A", "Child B", "Grandchild", "Root Page"]);
  });
});
