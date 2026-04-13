/**
 * Confluence Data Center API client.
 *
 * Fetches pages via the REST API v1, converts Confluence storage-format XHTML
 * to markdown, and supports recursive child-page traversal with preview.
 */

import { JSDOM } from "jsdom";
import TurndownService from "turndown";
import { validateUrlSafety } from "./ingest.js";
import type { ConfluencePreviewNode, ConfluencePreviewResult } from "./types.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface ConfluenceClientConfig {
  baseUrl: string;
  apiKeyEnv: string;
}

export interface ConfluenceFetchedPage {
  pageId: string;
  title: string;
  bodyHtml: string;
  version: number;
  childPageIds: string[];
  url: string;
}

export interface ConfluenceCrawlPage {
  pageId: string;
  title: string;
  markdown: string;
  url: string;
  depth: number;
}

export interface ConfluenceCrawlResult {
  title: string;
  pages: ConfluenceCrawlPage[];
}

// ---------------------------------------------------------------------------
// URL parsing
// ---------------------------------------------------------------------------

/**
 * Auto-detect whether a URL points to a Confluence instance.
 * Matches Data Center patterns:
 *   - /wiki/pages/viewpage.action?pageId=NNN
 *   - /wiki/display/SPACE/Title
 *   - /wiki/rest/api/content/NNN
 *   - /wiki/spaces/SPACE/pages/NNN/Title   (also Cloud-style, sometimes DC)
 */
export function isConfluenceUrl(input: string): boolean {
  if (!input.startsWith("http://") && !input.startsWith("https://")) {
    return false;
  }
  try {
    const url = new URL(input);
    const path = url.pathname.toLowerCase();
    if (path.includes("/wiki/pages/viewpage.action")) {
      return true;
    }
    if (/\/wiki\/display\/[^/]+\/.+/i.test(url.pathname)) {
      return true;
    }
    if (/\/wiki\/rest\/api\/content\/\d+/i.test(url.pathname)) {
      return true;
    }
    if (/\/wiki\/spaces\/[^/]+\/pages\/\d+/i.test(url.pathname)) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Parse a Confluence page URL or bare numeric page ID into base URL + page ID.
 *
 * @param input       Full URL or bare page ID string
 * @param configBaseUrl  Fallback base URL from vault config (required for bare IDs)
 */
export function parseConfluenceInput(input: string, configBaseUrl?: string): { baseUrl: string; pageId: string } {
  // Bare numeric page ID
  if (/^\d+$/.test(input.trim())) {
    if (!configBaseUrl) {
      throw new Error("A bare Confluence page ID requires `confluence.baseUrl` in swarmvault.config.json.");
    }
    return { baseUrl: configBaseUrl.replace(/\/+$/, ""), pageId: input.trim() };
  }

  const url = new URL(input);
  const base = `${url.protocol}//${url.host}`;

  // /wiki/pages/viewpage.action?pageId=12345
  const pageIdParam = url.searchParams.get("pageId");
  if (pageIdParam && /^\d+$/.test(pageIdParam)) {
    return { baseUrl: base, pageId: pageIdParam };
  }

  // /wiki/rest/api/content/12345
  const restMatch = url.pathname.match(/\/wiki\/rest\/api\/content\/(\d+)/);
  if (restMatch) {
    return { baseUrl: base, pageId: restMatch[1] };
  }

  // /wiki/spaces/SPACE/pages/12345/Title
  const spacesMatch = url.pathname.match(/\/wiki\/spaces\/[^/]+\/pages\/(\d+)/);
  if (spacesMatch) {
    return { baseUrl: base, pageId: spacesMatch[1] };
  }

  // /wiki/display/SPACE/Title — page ID is not in URL, need to resolve via API
  if (/\/wiki\/display\//.test(url.pathname)) {
    throw new Error(
      `Confluence display URLs (/wiki/display/SPACE/Title) do not contain a page ID. ` +
        `Please use the page ID URL instead: ${base}/wiki/pages/viewpage.action?pageId=<ID>`
    );
  }

  throw new Error(`Cannot parse Confluence page ID from URL: ${input}`);
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

export function resolveConfluenceAuth(apiKeyEnv: string): string {
  const token = process.env[apiKeyEnv];
  if (!token) {
    throw new Error(`Confluence API token not found. Set the ${apiKeyEnv} environment variable.`);
  }
  return `Bearer ${token}`;
}

// ---------------------------------------------------------------------------
// API calls
// ---------------------------------------------------------------------------

async function confluenceFetch(baseUrl: string, path: string, auth: string): Promise<Response> {
  const url = `${baseUrl}${path}`;
  await validateUrlSafety(url);
  const response = await fetch(url, {
    headers: {
      Authorization: auth,
      Accept: "application/json"
    }
  });
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new Error(`Confluence API error ${response.status} ${response.statusText} for ${url}: ${body.slice(0, 200)}`);
  }
  return response;
}

interface ConfluenceContentResponse {
  id: string;
  title: string;
  type: string;
  body?: {
    storage?: {
      value: string;
    };
  };
  version?: {
    number: number;
  };
  children?: {
    page?: {
      results: Array<{ id: string; title: string }>;
      size: number;
      _links?: { next?: string };
    };
  };
  _links?: {
    webui?: string;
    self?: string;
  };
}

interface ConfluenceChildrenResponse {
  results: Array<{ id: string; title: string }>;
  size: number;
  start: number;
  limit: number;
  _links?: { next?: string };
}

/**
 * Fetch a single Confluence page with its body and direct child page IDs.
 */
export async function fetchConfluencePage(
  config: ConfluenceClientConfig,
  pageId: string,
  auth: string,
  options?: { includeBody?: boolean }
): Promise<ConfluenceFetchedPage> {
  const includeBody = options?.includeBody ?? true;
  const expand = includeBody ? "body.storage,version,children.page" : "version,children.page";

  const response = await confluenceFetch(config.baseUrl, `/wiki/rest/api/content/${pageId}?expand=${expand}`, auth);
  const data: ConfluenceContentResponse = await response.json();

  const childPageIds = (data.children?.page?.results ?? []).map((child) => child.id);

  // If there are more children than the inline results, paginate
  if (data.children?.page?._links?.next) {
    const moreChildren = await fetchAllChildPageIds(config, pageId, auth);
    return {
      pageId: data.id,
      title: data.title,
      bodyHtml: data.body?.storage?.value ?? "",
      version: data.version?.number ?? 1,
      childPageIds: moreChildren,
      url: `${config.baseUrl}/wiki/pages/viewpage.action?pageId=${data.id}`
    };
  }

  return {
    pageId: data.id,
    title: data.title,
    bodyHtml: data.body?.storage?.value ?? "",
    version: data.version?.number ?? 1,
    childPageIds,
    url: `${config.baseUrl}/wiki/pages/viewpage.action?pageId=${data.id}`
  };
}

async function fetchAllChildPageIds(config: ConfluenceClientConfig, parentPageId: string, auth: string): Promise<string[]> {
  const ids: string[] = [];
  let start = 0;
  const limit = 25;
  let hasMore = true;

  while (hasMore) {
    const response = await confluenceFetch(
      config.baseUrl,
      `/wiki/rest/api/content/${parentPageId}/child/page?start=${start}&limit=${limit}`,
      auth
    );
    const data: ConfluenceChildrenResponse = await response.json();
    for (const child of data.results) {
      ids.push(child.id);
    }
    hasMore = Boolean(data._links?.next);
    start += limit;
  }

  return ids;
}

// ---------------------------------------------------------------------------
// Recursive fetch
// ---------------------------------------------------------------------------

/**
 * Recursively fetch all descendant pages under a parent page using BFS.
 */
export async function fetchConfluenceChildPagesRecursive(
  config: ConfluenceClientConfig,
  parentPageId: string,
  auth: string,
  maxPages: number = 50,
  maxDepth: number = 5
): Promise<ConfluenceFetchedPage[]> {
  const pages: ConfluenceFetchedPage[] = [];
  const visited = new Set<string>();
  const queue: Array<{ pageId: string; depth: number }> = [{ pageId: parentPageId, depth: 0 }];

  while (queue.length > 0 && pages.length < maxPages) {
    const current = queue.shift()!;
    if (visited.has(current.pageId)) {
      continue;
    }
    visited.add(current.pageId);

    const page = await fetchConfluencePage(config, current.pageId, auth);
    pages.push(page);

    if (current.depth < maxDepth) {
      for (const childId of page.childPageIds) {
        if (!visited.has(childId) && pages.length + queue.length < maxPages) {
          queue.push({ pageId: childId, depth: current.depth + 1 });
        }
      }
    }
  }

  return pages;
}

// ---------------------------------------------------------------------------
// Storage format → Markdown conversion
// ---------------------------------------------------------------------------

/**
 * Pre-process Confluence storage-format XHTML into cleaner HTML that
 * Turndown can handle. Uses regex-based replacements because JSDOM
 * does not handle XML-namespaced tags (ac:, ri:) well in HTML mode.
 */
function preprocessConfluenceStorage(storageHtml: string): string {
  let html = storageHtml;

  // Remove TOC/pagetree/children macros entirely
  html = html.replace(/<ac:structured-macro\s+ac:name="(?:toc|toc-zone|children|pagetree)"[^>]*>[\s\S]*?<\/ac:structured-macro>/gi, "");

  // Code / noformat macros → <pre><code>
  html = html.replace(
    /<ac:structured-macro\s+ac:name="(?:code|noformat)"[^>]*>([\s\S]*?)<\/ac:structured-macro>/gi,
    (_match, inner: string) => {
      const langMatch = inner.match(/<ac:parameter\s+ac:name="language"[^>]*>([^<]*)<\/ac:parameter>/i);
      const language = langMatch?.[1] ?? "";
      const bodyMatch =
        inner.match(/<ac:plain-text-body[^>]*><!\[CDATA\[([\s\S]*?)\]\]><\/ac:plain-text-body>/i) ??
        inner.match(/<ac:plain-text-body[^>]*>([\s\S]*?)<\/ac:plain-text-body>/i) ??
        inner.match(/<ac:rich-text-body[^>]*>([\s\S]*?)<\/ac:rich-text-body>/i);
      const text = bodyMatch?.[1] ?? "";
      const cls = language ? ` class="language-${language}"` : "";
      return `<pre><code${cls}>${text}</code></pre>`;
    }
  );

  // Info/note/warning/tip/panel macros → <blockquote> with label
  html = html.replace(
    /<ac:structured-macro\s+ac:name="(info|note|warning|tip|panel)"[^>]*>([\s\S]*?)<\/ac:structured-macro>/gi,
    (_match, name: string, inner: string) => {
      const bodyMatch = inner.match(/<ac:rich-text-body[^>]*>([\s\S]*?)<\/ac:rich-text-body>/i);
      const body = bodyMatch?.[1] ?? "";
      return `<blockquote><strong>[${name.toUpperCase()}]</strong> ${body}</blockquote>`;
    }
  );

  // Expand macros → <details><summary>
  html = html.replace(/<ac:structured-macro\s+ac:name="expand"[^>]*>([\s\S]*?)<\/ac:structured-macro>/gi, (_match, inner: string) => {
    const titleMatch = inner.match(/<ac:parameter\s+ac:name="title"[^>]*>([^<]*)<\/ac:parameter>/i);
    const title = titleMatch?.[1] ?? "Details";
    const bodyMatch = inner.match(/<ac:rich-text-body[^>]*>([\s\S]*?)<\/ac:rich-text-body>/i);
    const body = bodyMatch?.[1] ?? "";
    return `<details><summary>${title}</summary>${body}</details>`;
  });

  // Any remaining structured macros — keep body, drop the wrapper
  html = html.replace(
    /<ac:structured-macro\s+ac:name="([^"]*)"[^>]*>([\s\S]*?)<\/ac:structured-macro>/gi,
    (_match, name: string, inner: string) => {
      const bodyMatch = inner.match(/<ac:rich-text-body[^>]*>([\s\S]*?)<\/ac:rich-text-body>/i);
      const body = bodyMatch?.[1] ?? "";
      return `<!-- unsupported macro: ${name} -->${body}`;
    }
  );

  // Remove Confluence-specific elements
  html = html.replace(/<ac:image[^>]*>[\s\S]*?<\/ac:image>/gi, "");
  html = html.replace(/<ac:emoticon[^>]*\/?>/gi, "");
  html = html.replace(/<ac:inline-comment-marker[^>]*>[\s\S]*?<\/ac:inline-comment-marker>/gi, "");
  html = html.replace(/<ac:placeholder[^>]*>[\s\S]*?<\/ac:placeholder>/gi, "");

  // Convert ri:attachment references to text
  html = html.replace(/<ri:attachment\s+ri:filename="([^"]*)"[^>]*\/?>/gi, (_match, filename: string) => `[attachment: ${filename}]`);

  // Strip any remaining ac: or ri: tags but keep their content
  html = html.replace(/<\/?(?:ac|ri):[^>]*>/gi, "");

  return html;
}

/**
 * Convert Confluence storage-format XHTML to markdown.
 */
export function convertConfluenceStorageToMarkdown(storageHtml: string, pageUrl: string): { markdown: string; title: string } {
  const preprocessed = preprocessConfluenceStorage(storageHtml);
  const dom = new JSDOM(`<!DOCTYPE html><html><body>${preprocessed}</body></html>`, {
    url: pageUrl
  });
  const turndown = new TurndownService({
    headingStyle: "atx",
    codeBlockStyle: "fenced"
  });
  const markdown = turndown.turndown(dom.window.document.body.innerHTML);
  const title = dom.window.document.querySelector("h1")?.textContent?.trim() ?? "";
  return { markdown, title };
}

// ---------------------------------------------------------------------------
// Preview (dry-run)
// ---------------------------------------------------------------------------

/**
 * Build a preview tree of pages under a parent without fetching body content.
 */
export async function previewConfluenceTree(
  config: ConfluenceClientConfig,
  parentPageId: string,
  auth: string,
  maxPages: number = 50,
  maxDepth: number = 5
): Promise<ConfluencePreviewResult> {
  const nodeMap = new Map<string, ConfluencePreviewNode>();
  const visited = new Set<string>();
  const queue: Array<{ pageId: string; depth: number; parentId?: string }> = [{ pageId: parentPageId, depth: 0 }];
  let rootNode: ConfluencePreviewNode | null = null;
  let totalPages = 0;

  while (queue.length > 0 && totalPages < maxPages) {
    const current = queue.shift()!;
    if (visited.has(current.pageId)) {
      continue;
    }
    visited.add(current.pageId);

    const page = await fetchConfluencePage(config, current.pageId, auth, {
      includeBody: false
    });
    totalPages++;

    const node: ConfluencePreviewNode = {
      pageId: page.pageId,
      title: page.title,
      depth: current.depth,
      children: []
    };
    nodeMap.set(page.pageId, node);

    if (current.parentId && nodeMap.has(current.parentId)) {
      nodeMap.get(current.parentId)!.children.push(node);
    }

    if (current.depth === 0) {
      rootNode = node;
    }

    if (current.depth < maxDepth) {
      for (const childId of page.childPageIds) {
        if (!visited.has(childId) && totalPages + queue.length < maxPages) {
          queue.push({
            pageId: childId,
            depth: current.depth + 1,
            parentId: page.pageId
          });
        }
      }
    }
  }

  if (!rootNode) {
    throw new Error(`Failed to fetch root page ${parentPageId}`);
  }

  return { root: rootNode, totalPages };
}

// ---------------------------------------------------------------------------
// Full crawl (for sync)
// ---------------------------------------------------------------------------

/**
 * Crawl a Confluence page tree, fetching body content and converting to
 * markdown. Used by the managed-source sync pipeline.
 */
export async function crawlConfluenceSource(
  config: ConfluenceClientConfig,
  parentPageId: string,
  auth: string,
  options: { recursive?: boolean; maxPages?: number; maxDepth?: number } = {}
): Promise<ConfluenceCrawlResult> {
  const recursive = options.recursive ?? false;
  const maxPages = options.maxPages ?? 50;
  const maxDepth = options.maxDepth ?? 5;

  if (!recursive) {
    const page = await fetchConfluencePage(config, parentPageId, auth);
    const { markdown } = convertConfluenceStorageToMarkdown(page.bodyHtml, page.url);
    return {
      title: page.title,
      pages: [{ pageId: page.pageId, title: page.title, markdown, url: page.url, depth: 0 }]
    };
  }

  const fetched = await fetchConfluenceChildPagesRecursive(config, parentPageId, auth, maxPages, maxDepth);

  const rootPage = fetched[0];
  const crawlPages: ConfluenceCrawlPage[] = [];

  // Build depth map
  const depthMap = new Map<string, number>();
  depthMap.set(parentPageId, 0);
  for (const page of fetched) {
    const parentDepth = depthMap.get(page.pageId) ?? 0;
    for (const childId of page.childPageIds) {
      if (!depthMap.has(childId)) {
        depthMap.set(childId, parentDepth + 1);
      }
    }
  }

  for (const page of fetched) {
    const { markdown } = convertConfluenceStorageToMarkdown(page.bodyHtml, page.url);
    crawlPages.push({
      pageId: page.pageId,
      title: page.title,
      markdown,
      url: page.url,
      depth: depthMap.get(page.pageId) ?? 0
    });
  }

  return {
    title: rootPage?.title ?? `Confluence page ${parentPageId}`,
    pages: crawlPages
  };
}

// ---------------------------------------------------------------------------
// Tree rendering (for CLI preview output)
// ---------------------------------------------------------------------------

export function renderPreviewTree(result: ConfluencePreviewResult): string {
  const lines: string[] = [];

  function walk(node: ConfluencePreviewNode, prefix: string, isLast: boolean, isRoot: boolean): void {
    const connector = isRoot ? "" : isLast ? "\\-- " : "+-- ";
    const line = `${prefix}${connector}${node.title} (page ${node.pageId})`;
    lines.push(line);

    const childPrefix = isRoot ? "" : prefix + (isLast ? "    " : "|   ");
    for (let i = 0; i < node.children.length; i++) {
      walk(node.children[i], childPrefix, i === node.children.length - 1, false);
    }
  }

  walk(result.root, "", true, true);
  lines.push("");
  lines.push(`Total: ${result.totalPages} pages`);
  return lines.join("\n");
}
