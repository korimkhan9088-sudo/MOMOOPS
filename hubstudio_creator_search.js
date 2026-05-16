const path = require("path");

function requirePlaywright() {
  const bundledNodeModules = path.join(
    process.env.USERPROFILE || "",
    ".cache",
    "codex-runtimes",
    "codex-primary-runtime",
    "dependencies",
    "node",
    "node_modules"
  );
  const candidates = [
    "playwright",
    "playwright-core",
    process.env.PLAYWRIGHT_PATH,
    process.env.PLAYWRIGHT_CORE_PATH,
    path.join(bundledNodeModules, "playwright"),
    path.join(bundledNodeModules, "playwright-core"),
    path.join(bundledNodeModules, ".pnpm", "node_modules", "playwright-core"),
  ].filter(Boolean);

  for (const candidate of candidates) {
    try {
      return require(candidate);
    } catch {
      // Try the next configured location.
    }
  }
  throw new Error("Cannot find playwright or playwright-core");
}

function parseArgs() {
  if (!process.argv[2]) {
    throw new Error("Missing JSON arguments");
  }
  return JSON.parse(process.argv[2]);
}

function firstQueryValue(url, key) {
  try {
    return new URL(url).searchParams.get(key);
  } catch {
    return null;
  }
}

function findShopId(pages) {
  for (const page of pages) {
    const shopId = firstQueryValue(page.url(), "shop_id");
    if (shopId) return shopId;
  }
  return null;
}

function jpMetricToNumber(value) {
  const text = String(value || "").replace(/,/g, "").trim();
  if (!text || text === "--") return 0;
  const match = text.match(/([0-9]+(?:\.[0-9]+)?)/);
  if (!match) return 0;
  const n = Number(match[1]);
  if (!Number.isFinite(n)) return 0;
  if (text.includes("百万+")) return Math.round(n * 1000000);
  if (text.includes("万")) return Math.round(n * 10000);
  return Math.round(n);
}

function compactLines(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function findMetric(lines, start, label, stopLabels) {
  for (let i = start; i < lines.length; i += 1) {
    if (stopLabels.includes(lines[i])) return null;
    if (lines[i] === label && i > 0) {
      return { value: lines[i - 1], index: i + 1 };
    }
  }
  return null;
}

function findMetricAny(lines, start, labels, stopLabels) {
  for (const label of labels) {
    const metric = findMetric(lines, start, label, stopLabels);
    if (metric) return metric;
  }
  return null;
}

function looksLikeCreatorAccount(line) {
  if (!line || line.length > 80) return false;
  if (/[\s]/.test(line)) return false;
  if (/^(JP|GMV|販売数|成交件数|平均視聴数|平均播放量|招待|邀请|関連性|相关性|ProBoost|フィルター条件|筛选条件)$/.test(line)) return false;
  return /[A-Za-z0-9_.]/.test(line);
}

function extractCreators(text, { brand, containerCode, limit }) {
  const lines = compactLines(text);
  const sortIndex = Math.max(lines.lastIndexOf("関連性"), lines.lastIndexOf("相关性"));
  let i = sortIndex >= 0 ? sortIndex + 1 : 0;
  const creators = [];
  const stopLabels = ["ProBoost", "フィルター条件", "筛选条件", "並べ替え", "排序依据", "関連性", "相关性"];

  while (i < lines.length && creators.length < limit) {
    const account = lines[i];
    if (!looksLikeCreatorAccount(account)) {
      i += 1;
      continue;
    }

    const name = lines[i + 1] || account;
    const category = lines[i + 2] || "";
    i += 3;

    while (lines[i] && /^,\s*\+\d+/.test(lines[i])) i += 1;

    const audienceLine = lines[i] || "";
    const followersText = (audienceLine.match(/^(.+?),\s*(男性|女性|Male|Female)/) || [])[1] || "";
    if (audienceLine) i += 1;

    const gmv = findMetric(lines, i, "GMV", stopLabels);
    if (!gmv) {
      i += 1;
      continue;
    }
    const sales = findMetricAny(lines, gmv.index, ["販売数", "成交件数"], stopLabels);
    const views = findMetricAny(lines, sales ? sales.index : gmv.index, ["平均視聴数", "平均播放量"], stopLabels);
    const endIndex = views ? views.index : sales ? sales.index : gmv.index;

    creators.push({
      id: `hubstudio-${Date.now()}-${creators.length}`,
      source: "hubstudio",
      container_code: containerCode,
      brand,
      stage: "Hubstudio搜索",
      name,
      platform: "TikTok Shop",
      account,
      profile_url: "",
      contact_method: "Hubstudio",
      contact_value: "在Hubstudio中查看",
      category,
      country_or_region: "JP",
      followers: jpMetricToNumber(followersText),
      gmv_range: gmv.value || "",
      avg_video_views: jpMetricToNumber(views ? views.value : ""),
      sample_status: "待审核",
      cooperation_type: "未填写",
      notes: [audienceLine, sales ? `销售数：${sales.value}` : ""].filter(Boolean).join("；"),
    });

    i = endIndex;
    while (lines[i] && !["招待", "邀请"].includes(lines[i]) && !looksLikeCreatorAccount(lines[i])) i += 1;
    if (["招待", "邀请"].includes(lines[i])) i += 1;
  }

  return creators;
}

async function getAllPages(browser) {
  return browser.contexts().flatMap((context) => context.pages());
}

async function ensureCreatorPage(browser) {
  let pages = await getAllPages(browser);
  let page = pages.find((item) => item.url().includes("affiliate.tiktok.com/connection/creator?"));
  if (page) return page;

  const shopId = findShopId(pages);
  if (shopId) {
    page =
      pages.find((item) => item.url().includes("affiliate.tiktok.com/")) ||
      pages.find((item) => item.url().startsWith("https://")) ||
      pages[0];
    const targetUrl = `https://affiliate.tiktok.com/connection/creator?shop_region=JP&shop_id=${shopId}`;
    await page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: 45000 });
    return page;
  }

  page =
    pages.find((item) => item.url().includes("seller-jp.tiktok.com/affiliate/landing")) ||
    pages.find((item) => item.url().startsWith("https://")) ||
    pages[0];
  if (!page) {
    const context = browser.contexts()[0];
    page = await context.newPage();
  }

  await page.goto("https://seller-jp.tiktok.com/affiliate/landing?shop_region=JP", {
    waitUntil: "domcontentloaded",
    timeout: 45000,
  });
  await page.waitForTimeout(3000);
  for (const frame of page.frames()) {
    if (!frame.url().includes("affiliate.tiktok.com/center")) continue;
    const button = frame.getByText("前往联盟中心首页", { exact: true });
    if ((await button.count()) > 0) {
      const before = await getAllPages(browser);
      await button.click({ timeout: 10000 });
      await page.waitForTimeout(5000);
      const after = await getAllPages(browser);
      const opened = after.find(
        (item) =>
          !before.includes(item) &&
          item.url().includes("affiliate.tiktok.com/platform/homepage")
      );
      if (opened) page = opened;
      break;
    }
  }

  pages = await getAllPages(browser);
  page = pages.find((item) => item.url().includes("affiliate.tiktok.com/platform/homepage")) || page;
  const creatorMenu = page.locator('[role="menuitem"]').filter({ hasText: "クリエイターを探す" });
  if ((await creatorMenu.count()) > 0) {
    await creatorMenu.first().evaluate((element) => element.click());
    await page.waitForTimeout(5000);
  }
  return page;
}

function normalizeSearchTarget(target) {
  const value = String(target || "").trim().toLowerCase();
  if (["product", "promoted_product", "promoted-product", "商品", "推广商品"].includes(value)) {
    return "product";
  }
  if (["tag", "hashtag", "topic", "标签", "话题标签"].includes(value)) {
    return "tag";
  }
  return "creator";
}

async function clickSearchSuggestion(page, query, searchTarget) {
  return page.evaluate(({ keyword, target }) => {
    const normalize = (value) =>
      String(value || "")
        .replace(/\s+/g, " ")
        .trim();
    const lower = (value) => normalize(value).toLowerCase();
    const isVisible = (element) => {
      const style = window.getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return (
        style.display !== "none" &&
        style.visibility !== "hidden" &&
        rect.width > 0 &&
        rect.height > 0 &&
        rect.bottom >= 0 &&
        rect.top <= window.innerHeight
      );
    };

    const productLabels = ["推广商品", "商品", "Promoted products", "Products", "プロモーション商品"];
    const tagLabels = ["标签", "话题标签", "话题标签、提及和关键词", "Hashtags", "Tags", "ハッシュタグ"];
    const creatorLabels = ["达人", "创作者", "Creators", "クリエイター"];
    const allLabels = new Set([...productLabels, ...tagLabels, ...creatorLabels].map(lower));

    const clickFirstMenuItemInGroup = (labels) => {
      const labelKeys = labels.map(lower);
      const groups = Array.from(document.querySelectorAll(".arco-menu-group, [class*='menu-item-group'], [role='group']"))
        .filter(isVisible)
        .map((element) => ({
          element,
          key: lower(element.innerText || element.textContent || ""),
        }));
      const group = groups.find((item) => labelKeys.some((label) => item.key.includes(label)));
      if (!group) return null;

      const items = Array.from(group.element.querySelectorAll(".arco-menu-item, [role='menuitem'], [role='option'], li"))
        .filter(isVisible)
        .map((element) => {
          const text = normalize(element.innerText || element.textContent || element.getAttribute("aria-label") || "");
          return { element, text, key: lower(text) };
        })
        .filter((item) => {
          if (!item.text) return false;
          if (allLabels.has(item.key)) return false;
          return item.key.includes(lower(keyword).slice(0, Math.min(4, lower(keyword).length)));
        });

      const choice = items[0] || null;
      if (!choice) return null;
      choice.element.click();
      return { ok: true, target, text: choice.text };
    };

    if (target === "product") {
      const groupedChoice = clickFirstMenuItemInGroup(productLabels);
      if (groupedChoice) return groupedChoice;
    }
    if (target === "tag") {
      const groupedChoice = clickFirstMenuItemInGroup(tagLabels);
      if (groupedChoice) return groupedChoice;
    }

    const elements = Array.from(
      document.querySelectorAll("li, [role='option'], button, [role='button'], div, span, p")
    )
      .filter(isVisible)
      .map((element) => {
        const text = normalize(element.innerText || element.textContent || element.getAttribute("aria-label") || "");
        const rect = element.getBoundingClientRect();
        return { element, text, key: lower(text), rect };
      })
      .filter((item) => item.text && item.text.length <= 120);

    const leafItems = elements.filter((item) => {
      const childWithSameText = Array.from(item.element.children || []).some((child) => {
        if (!isVisible(child)) return false;
        return lower(child.innerText || child.textContent || child.getAttribute("aria-label") || "") === item.key;
      });
      return !childWithSameText;
    });

    const sorted = leafItems.sort((a, b) => a.rect.top - b.rect.top || a.rect.left - b.rect.left);
    const findHeader = (labels) =>
      sorted.find((item) => labels.map(lower).includes(item.key));
    const firstBelow = (header, labelsToSkip) =>
      sorted.find((item) => {
        if (item.rect.top <= header.rect.top + 4) return false;
        if (labelsToSkip.has(item.key)) return false;
        if (!item.key.includes(lower(keyword).slice(0, Math.min(4, lower(keyword).length)))) return false;
        return true;
      });

    let choice = null;
    if (target === "product") {
      const header = findHeader(productLabels);
      choice = header ? firstBelow(header, allLabels) : null;
    } else if (target === "tag") {
      const header = findHeader(tagLabels);
      choice = header ? firstBelow(header, allLabels) : null;
    } else {
      const firstNonCreatorHeader = sorted.find((item) =>
        [...productLabels, ...tagLabels].map(lower).includes(item.key)
      );
      choice = sorted.find((item) => {
        if (allLabels.has(item.key)) return false;
        if (firstNonCreatorHeader && item.rect.top >= firstNonCreatorHeader.rect.top) return false;
        return item.key.includes(lower(keyword));
      });
    }

    if (!choice) return { ok: false, target };
    choice.element.click();
    return { ok: true, target, text: choice.text };
  }, { keyword: query, target: searchTarget });
}

async function runKeywordSearch(page, query, searchTarget = "creator") {
  const keyword = String(query || "").trim();
  if (!keyword) return;

  const target = normalizeSearchTarget(searchTarget);
  const searchInput = page.locator('input[data-tid="m4b_input_search"]').first();
  await searchInput.waitFor({ state: "visible", timeout: 30000 });
  await searchInput.fill(keyword);
  await page.waitForTimeout(1200);
  const suggestion = target === "creator" ? { ok: false } : await clickSearchSuggestion(page, keyword, target);
  if (!suggestion.ok) {
    await searchInput.press("Enter");
  }
  await page.waitForTimeout(6000);
}

async function waitForAccountsInResults(page, accounts) {
  const targets = accounts.map((item) => String(item || "").trim()).filter(Boolean);
  if (!targets.length) return;
  await page
    .waitForFunction(
      (items) => {
        const text = String(document.body.innerText || document.body.textContent || "");
        return items.some((item) => text.includes(item));
      },
      targets,
      { timeout: 30000 }
    )
    .catch(() => {});
  await page.waitForTimeout(1000);
}

async function clearCreatorSelections(page) {
  await page.evaluate(() => {
    const cards = Array.from(document.querySelectorAll("[class*='creator-card__StyledCard']"));
    for (const card of cards) {
      const checkbox = card.querySelector("input[type='checkbox']");
      if (checkbox && checkbox.checked) checkbox.click();
      const roleCheckbox = card.querySelector("[role='checkbox']");
      if (roleCheckbox && roleCheckbox.getAttribute("aria-checked") === "true") {
        roleCheckbox.click();
      }
    }
  });
  await page.waitForTimeout(600);
}

async function closeOpenModals(page) {
  const closed = await page.evaluate(() => {
    const labels = ["取消", "キャンセル", "Cancel"];
    const modals = Array.from(document.querySelectorAll("[role='dialog'], .arco-modal")).reverse();
    let didClose = false;

    for (const modal of modals) {
      const closeIcon = modal.querySelector('[aria-label="Close"], .arco-modal-close-icon');
      if (closeIcon) {
        closeIcon.click();
        didClose = true;
        continue;
      }

      const buttons = Array.from(modal.querySelectorAll("button, [role='button']"));
      const cancelButton = buttons.find((button) => {
        const label = String(button.innerText || button.textContent || button.getAttribute("aria-label") || "").trim();
        return labels.includes(label);
      });
      if (cancelButton) {
        cancelButton.click();
        didClose = true;
      }
    }

    return didClose;
  });
  if (closed) await page.waitForTimeout(1200);
}

async function clickInviteButtonNearAccount(page, account) {
  return page.evaluate((targetAccount) => {
    const normalizedTarget = String(targetAccount || "").trim().toLowerCase();
    const labels = ["邀请", "招待", "Invite"];
    const exactText = (node) => String(node.textContent || "").trim().toLowerCase();
    const allNodes = Array.from(document.querySelectorAll("span, div, p"));
    const accountNode = allNodes.find((node) => exactText(node) === normalizedTarget);
    if (!accountNode) return { ok: false, reason: "没有在当前搜索页找到该达人账号" };

    let card = accountNode;
    for (let depth = 0; depth < 10 && card; depth += 1, card = card.parentElement) {
      const text = String(card.innerText || card.textContent || "");
      if (!text.includes(targetAccount)) continue;
      if (!(text.includes("GMV") || text.includes("平均") || text.includes("粉丝"))) continue;

      const buttons = Array.from(card.querySelectorAll("button, [role='button']"));
      const inviteButton = buttons.find((button) => {
        const label = String(button.innerText || button.textContent || button.getAttribute("aria-label") || "").trim();
        return labels.includes(label);
      });
      if (inviteButton) {
        inviteButton.click();
        return { ok: true, source: "search-card" };
      }
    }

    return { ok: false, reason: "找到了达人账号，但没有找到对应的邀请按钮" };
  }, account);
}

async function selectCreatorCardNearAccount(page, account) {
  return page.evaluate((targetAccount) => {
    const normalizedTarget = String(targetAccount || "").trim().toLowerCase();
    const exactText = (node) => String(node.textContent || "").trim().toLowerCase();
    const allNodes = Array.from(document.querySelectorAll("span, div, p"));
    const accountNode = allNodes.find((node) => exactText(node) === normalizedTarget);
    if (!accountNode) return { ok: false, account: targetAccount, reason: "not-found" };

    let card = accountNode;
    for (let depth = 0; depth < 10 && card; depth += 1, card = card.parentElement) {
      const text = String(card.innerText || card.textContent || "");
      if (!text.includes(targetAccount)) continue;
      if (!(text.includes("GMV") || text.includes("平均") || text.includes("粉丝"))) continue;

      const checkbox = card.querySelector("input[type='checkbox']");
      if (checkbox) {
        if (!checkbox.checked) checkbox.click();
        return { ok: true, account: targetAccount };
      }

      const roleCheckbox = card.querySelector("[role='checkbox']");
      if (roleCheckbox) {
        const checked = roleCheckbox.getAttribute("aria-checked") === "true";
        if (!checked) roleCheckbox.click();
        return { ok: true, account: targetAccount };
      }
    }

    return { ok: false, account: targetAccount, reason: "checkbox-not-found" };
  }, account);
}

async function clickBatchInviteButton(page) {
  return page.evaluate(() => {
    const labels = ["批量邀请", "一括招待", "Bulk invite"];
    const nodes = Array.from(document.querySelectorAll("button, [role='button']"));
    const button = nodes.find((node) => {
      const label = String(node.innerText || node.textContent || node.getAttribute("aria-label") || "").trim();
      if (!labels.includes(label)) return false;
      if (node.disabled) return false;
      if (node.getAttribute("aria-disabled") === "true") return false;
      return !String(node.className || "").includes("disabled");
    });
    if (!button) return false;
    button.click();
    return true;
  });
}

async function selectInvitationByName(page, invitationName) {
  const target = String(invitationName || "").trim();
  if (!target) return { ok: false, skipped: true };

  const trySelect = async () =>
    page.evaluate((name) => {
      const normalize = (value) =>
        String(value || "")
          .replace(/\s+/g, " ")
          .trim()
          .toLowerCase();
      const needle = normalize(name);
      const modal = Array.from(document.querySelectorAll("[role='dialog'], .arco-modal"))
        .reverse()
        .find((element) => {
          const text = normalize(element.innerText || element.textContent || "");
          return text.includes("邀请名称") && text.includes(needle);
        });
      if (!modal) return { ok: false, reason: "invitation-modal-not-found" };

      const nodes = Array.from(modal.querySelectorAll("div, span, p, label")).filter((element) =>
        normalize(element.innerText || element.textContent || "").includes(needle)
      );
      for (const node of nodes) {
        let row = node;
        for (let depth = 0; depth < 10 && row; depth += 1, row = row.parentElement) {
          const text = normalize(row.innerText || row.textContent || "");
          if (!text.includes(needle)) continue;
          if (!(text.includes("id") || text.includes("商品") || text.includes("已邀请") || text.includes("查看详情"))) {
            continue;
          }

          const radio = row.querySelector("input[type='radio']");
          if (radio) {
            if (!radio.checked) radio.click();
            return { ok: true, invitation: name };
          }
        }
      }

      return { ok: false, reason: "invitation-not-found" };
    }, target);

  let result = await trySelect();
  if (result.ok) return result;

  const searchInput = page.locator('input[placeholder="搜索邀请名称"]').last();
  if ((await searchInput.count()) > 0) {
    await searchInput.fill(target);
    await page.waitForTimeout(2000);
    result = await trySelect();
  }
  return result;
}

async function clickFinalInvitationButton(page) {
  return page.evaluate(() => {
    const labels = ["邀请", "招待", "Invite"];
    const modal = Array.from(document.querySelectorAll("[role='dialog'], .arco-modal")).reverse()[0];
    if (!modal) return { ok: false, reason: "invitation-modal-not-found" };

    const footer = modal.querySelector(".arco-modal-footer") || modal;
    const buttons = Array.from(footer.querySelectorAll("button, [role='button']"));
    const button = buttons.find((node) => {
      const label = String(node.innerText || node.textContent || node.getAttribute("aria-label") || "").trim();
      return labels.includes(label);
    });
    if (!button) return { ok: false, reason: "final-invite-button-not-found" };
    if (button.disabled || button.getAttribute("aria-disabled") === "true") {
      return { ok: false, reason: "final-invite-button-disabled" };
    }

    button.click();
    return { ok: true };
  });
}

function firstMatch(text, regex) {
  const match = String(text || "").match(regex);
  return match ? match[0].trim() : "";
}

function parseProductId(text) {
  const match = String(text || "").match(/\bID[:：]\s*([A-Za-z0-9_-]+)/i);
  return match ? match[1] : "";
}

function sampleStatusFromText(text) {
  const value = String(text || "");
  const statusAliases = [
    ["待审核", ["待审核", "レビュー待ち", "Pending review", "Review pending", "Awaiting review", "Pending approval"]],
    ["已同意", ["已同意", "承認済み", "Approved", "Accepted"]],
    ["已拒绝", ["已拒绝", "却下済み", "拒否済み", "Rejected", "Declined"]],
    ["待发货", ["待发货", "発送準備完了", "発送待ち", "Ready to ship", "Pending shipment", "Awaiting shipment"]],
    ["已发货", ["已发货", "発送済み", "Shipped"]],
    ["处理中", ["处理中", "進行中", "In progress", "Processing"]],
    ["已完成", ["已完成", "完了", "Completed"]],
    ["已取消", ["已取消", "キャンセル済み", "Canceled", "Cancelled"]],
  ];
  for (const [status, aliases] of statusAliases) {
    if (aliases.some((alias) => value.includes(alias))) return status;
  }
  return "";
}

function validRemainingFromText(text) {
  const value = String(text || "");
  return (
    firstMatch(value, /逾期|已过期|期限切れ|Expired|Overdue/i) ||
    firstMatch(value, /(?:有效期剩余|有效剩余期|剩余|残り|Valid period|Validity period|Valid remaining|Remaining validity|Remaining|Expires in)?\s*\d+\s*(?:天|日|days?|時間|小时|hours?|hrs?)/i) ||
    firstMatch(value, /\d+\s*(?:天|日|days?|hours?|hrs?)/i)
  );
}

function commissionFromText(text) {
  return firstMatch(text, /\d+(?:\.\d+)?\s*%/);
}

function accountFromText(text) {
  const match = String(text || "").match(/@[A-Za-z0-9_.-]+/);
  return match ? match[0] : "";
}

function bareCreatorAccountFromText(text) {
  const account = accountFromText(text);
  if (account) return account;
  const lines = compactLines(text);
  const candidate = lines.find((line) => {
    const value = String(line || "").trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/.test(value)) return false;
    if (/^\d+$/.test(value)) return false;
    if (/^(MIR|OKUYOSHI|HOME|SHOP|SKU|ID)$/i.test(value)) return false;
    return /[a-z]/.test(value) && /[._-]|\d/.test(value);
  });
  return candidate ? `@${candidate}` : "";
}

function looksLikeTableHeader(line) {
  const text = String(line || "").trim();
  if (
    /^(Creator|Creators|Creator name|Followers|Estimated publish rate|Est\.?\s*publish rate|Estimated posting rate|Publish rate|Sales|Sales volume|GMV|Average video views|Avg\.?\s*video views|Average views per video|Product|Products|SKU|Commission|Valid period|Validity period|Valid until|Valid remaining|Remaining validity|Status|Action|Actions)$/i.test(text)
  ) {
    return true;
  }
  return /^(クリエイター|フォロワー|推定投稿率|販売量|動画あたりの平均視聴数|商品|产品|SKU|佣金|手数料|有效期剩余|有效剩余期|有効期限|状態|状态|ステータス|操作|Product|Commission|Status)$/i.test(line);
}

function looksLikeSampleAction(line) {
  if (/^(Accept|Decline|Approve|Reject|View|Details)$/i.test(String(line || "").trim())) return true;
  return /^(同意|拒绝|查看|详情|Approve|Reject|承認|却下|拒否)$/.test(line);
}

function extractProductInfoFromText(text, brand = "") {
  const lines = compactLines(text).filter((line) => !looksLikeTableHeader(line));
  const productId = parseProductId(text);
  const quantityLine = lines.find((line) => /样品数量|サンプル(?:数量|数)|Sample quantity/i.test(line)) || "";
  const productLine =
    lines.find((line) => {
      if (!line || line.startsWith("ID:") || line.startsWith("ID：")) return false;
      if (line === productId || /样品数量|サンプル(?:数量|数)|Sample quantity/i.test(line) || looksLikeSampleAction(line)) return false;
      if (bareCreatorAccountFromText(line)) return false;
      if (commissionFromText(line) || validRemainingFromText(line) || sampleStatusFromText(line)) return false;
      if (brand && line.toUpperCase().includes(String(brand).toUpperCase())) return true;
      return line.length > 8 && !/^\d/.test(line);
    }) || "";
  return { product: productLine, productId, quantityLine };
}

function dedupeSampleRequests(requests, limit) {
  const seen = new Set();
  const unique = [];
  for (const request of requests) {
    if (!(request.account || request.name) || !(request.product || request.product_id)) continue;
    const key = [
      request.account || "",
      request.product_id || request.product || "",
      request.sku || "",
    ].join("|").toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(request);
    if (unique.length >= limit) break;
  }
  return unique;
}

function extractSampleRequestsFromText(text, { brand, limit }) {
  const lines = compactLines(text);
  const requests = [];
  let creator = {};

  for (let i = 0; i < lines.length && requests.length < limit; i += 1) {
    const line = lines[i];
    const account = bareCreatorAccountFromText(lines.slice(i, i + 2).join("\n"));
    const looksLikeCreatorLine =
      account &&
      !looksLikeTableHeader(line) &&
      !looksLikeSampleAction(line) &&
      !parseProductId(line) &&
      !commissionFromText(line) &&
      !validRemainingFromText(line) &&
      !sampleStatusFromText(line);
    if (looksLikeCreatorLine) {
      const nextLine = lines[i + 1] || "";
      creator = {
        account,
        name:
          nextLine &&
          !looksLikeTableHeader(nextLine) &&
          !bareCreatorAccountFromText(nextLine) &&
          !commissionFromText(nextLine) &&
          !nextLine.includes("円") &&
          !/^\d+(?:[,.]\d+)?(?:\s*万)?$/.test(nextLine)
            ? nextLine
            : "",
      };
      continue;
    }

    const windowText = lines.slice(i, i + 12).join("\n");
    const hasProductIdNearby = /\bID[:：]\s*[A-Za-z0-9_-]+/i.test(windowText);
    const hasSampleMetaNearby =
      commissionFromText(windowText) || validRemainingFromText(windowText) || sampleStatusFromText(windowText);
    const looksLikeProduct =
      hasProductIdNearby &&
      hasSampleMetaNearby &&
      !looksLikeTableHeader(lines[i]) &&
      !looksLikeSampleAction(lines[i]);
    if (!looksLikeProduct) continue;

    const productInfo = extractProductInfoFromText(windowText, brand);
    const sku =
      lines.slice(i, i + 12).find((line) => {
        if (!line || line === productInfo.product || line === productInfo.quantityLine) return false;
        if (bareCreatorAccountFromText(line)) return false;
        if (looksLikeTableHeader(line) || looksLikeSampleAction(line)) return false;
        if (line.startsWith("ID:") || line.startsWith("ID：")) return false;
        if (/样品数量|サンプル(?:数量|数)|Sample quantity/i.test(line)) return false;
        if (commissionFromText(line) || validRemainingFromText(line) || sampleStatusFromText(line)) return false;
        return line.length <= 80 && !line.includes("円") && !/^\d+(?:[,.]\d+)?(?:\s*万)?$/.test(line);
      }) || "";

    requests.push({
      brand,
      platform: "TikTok Shop",
      account: creator.account || "",
      name: creator.name || "",
      product: productInfo.product || lines[i],
      product_id: productInfo.productId,
      sku,
      commission: commissionFromText(windowText),
      valid_remaining: validRemainingFromText(windowText),
      sample_status: sampleStatusFromText(windowText) || "待审核",
      notes: productInfo.quantityLine,
    });
  }

  return dedupeSampleRequests(requests, limit);
}

async function getBodyText(page, timeout = 5000) {
  try {
    return await page.locator("body").first().innerText({ timeout });
  } catch {
    return "";
  }
}

function looksLikeSampleRequestsPage(text, url = "") {
  const value = String(text || "");
  let isSampleRequestListUrl = false;
  let isKnownNonSampleUrl = false;
  try {
    const parsed = new URL(url);
    const pathname = parsed.pathname;
    isSampleRequestListUrl = pathname.includes("/sample-request") || pathname.includes("/sample");
    isKnownNonSampleUrl =
      pathname.includes("/seller/im") ||
      pathname.includes("/connection/creator") ||
      pathname.includes("/creator/detail") ||
      pathname.includes("/platform/homepage") ||
      pathname.includes("/homepage");
  } catch {
    isSampleRequestListUrl = false;
  }
  if (isKnownNonSampleUrl) return false;
  if (isSampleRequestListUrl) return true;
  return (
    ((value.includes("样品申请") && value.includes("全部") && value.includes("待审核")) ||
      value.includes("サンプル") ||
      /sample requests?/i.test(value)) &&
    (value.includes("佣金") || value.includes("Commission") || value.includes("有效期") || value.includes("SKU"))
  );
}

async function findSampleRequestsPage(pages) {
  for (const page of pages) {
    if (!page.url().includes("affiliate.tiktok.com") && !page.url().includes("seller-jp.tiktok.com")) {
      continue;
    }
    const text = await getBodyText(page, 2500);
    if (looksLikeSampleRequestsPage(text, page.url())) return page;
  }
  return null;
}

async function clickSampleRequestsMenu(page) {
  const labels = ["样品申请", "サンプル申請", "サンプルリクエスト", "Sample requests", "Sample request"];
  return clickTextEverywhere(page, labels);
}

async function clickTextTarget(target, labels) {
  return target.evaluate((menuLabels) => {
    const normalize = (value) =>
      String(value || "")
        .replace(/\s+/g, " ")
        .trim();
    const isVisible = (element) => {
      const style = window.getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0;
    };
    const selectors = "a, button, [role='button'], [role='menuitem'], .arco-menu-item, div, span";
    const nodes = Array.from(document.querySelectorAll(selectors)).filter(isVisible);
    for (const label of menuLabels) {
      const node = nodes.find((element) => {
        const text = normalize(element.innerText || element.textContent || element.getAttribute("aria-label") || "");
        return text === label || (label.length >= 4 && text.includes(label));
      });
      if (!node) continue;
      const clickable =
        node.closest("a, button, [role='button'], [role='menuitem'], .arco-menu-item") || node;
      clickable.click();
      return { ok: true, label };
    }
    return { ok: false };
  }, labels);
}

async function clickTextEverywhere(page, labels) {
  const pageResult = await clickTextTarget(page, labels).catch(() => ({ ok: false }));
  if (pageResult.ok) return { ...pageResult, scope: "page" };
  for (const frame of page.frames()) {
    const frameResult = await clickTextTarget(frame, labels).catch(() => ({ ok: false }));
    if (frameResult.ok) return { ...frameResult, scope: "frame", frameUrl: frame.url() };
  }
  return { ok: false };
}

const SELLER_AFFILIATE_MENU_LABELS = [
  "联盟",
  "聯盟",
  "Affiliate",
  "Affiliates",
  "アフィリエイト",
  "アフィリエイトセンター",
];

const AFFILIATE_CENTER_HOME_LABELS = [
  "前往联盟中心首页",
  "前往聯盟中心首頁",
  "Go to Affiliate Center",
  "Go to affiliate center homepage",
  "Affiliate Center homepage",
  "アフィリエイトセンターへ",
  "アフィリエイトセンターのホーム",
  "アフィリエイトセンターホーム",
];

function sampleRequestTargetUrls(shopId = "") {
  const suffix = shopId ? `&shop_id=${encodeURIComponent(shopId)}` : "";
  return [
    `https://affiliate.tiktok.com/product/sample-request?shop_region=JP${suffix}`,
    `https://affiliate.tiktok.com/connection/sample-request?shop_region=JP${suffix}`,
    `https://affiliate.tiktok.com/connection/sample?shop_region=JP${suffix}`,
    `https://affiliate.tiktok.com/platform/sample-request?shop_region=JP${suffix}`,
  ];
}

async function gotoSampleRequestUrls(page, shopId = "") {
  for (const targetUrl of sampleRequestTargetUrls(shopId)) {
    await page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: 45000 }).catch(() => {});
    await page.waitForTimeout(4500);
    if (looksLikeSampleRequestsPage(await getBodyText(page, 3000), page.url())) return page;
  }
  return null;
}

async function enterAffiliateCenterFromSeller(page, browser) {
  if (!page.url().includes("seller-") && !page.url().includes("seller.")) return page;

  const beforePages = await getAllPages(browser);
  const menuClicked = await clickTextEverywhere(page, SELLER_AFFILIATE_MENU_LABELS);
  if (menuClicked.ok) {
    await page.waitForTimeout(3000);
  }

  let pages = await getAllPages(browser);
  page =
    pages.find((item) => item.url().includes("seller-jp.tiktok.com/affiliate/landing")) ||
    pages.find((item) => item.url().includes("seller.") && item.url().includes("/affiliate")) ||
    page;

  if (!page.url().includes("/affiliate")) {
    await page.goto("https://seller-jp.tiktok.com/affiliate/landing?shop_region=JP", {
      waitUntil: "domcontentloaded",
      timeout: 45000,
    }).catch(() => {});
    await page.waitForTimeout(3000);
  }

  const homeClicked = await clickTextEverywhere(page, AFFILIATE_CENTER_HOME_LABELS);
  if (homeClicked.ok) {
    await page.waitForTimeout(6000);
    pages = await getAllPages(browser);
    const opened = pages.find(
      (item) =>
        !beforePages.includes(item) &&
        item.url().includes("affiliate.tiktok.com")
    );
    page =
      opened ||
      pages.find((item) => item.url().includes("affiliate.tiktok.com/platform/homepage")) ||
      pages.find((item) => item.url().includes("affiliate.tiktok.com/center")) ||
      pages.find((item) => item.url().includes("affiliate.tiktok.com")) ||
      page;
  }

  return page;
}

async function ensureSampleRequestsPage(browser) {
  let pages = await getAllPages(browser);
  let page = await findSampleRequestsPage(pages);
  if (page) return page;

  page =
    pages.find((item) => item.url().includes("affiliate.tiktok.com/")) ||
    pages.find((item) => item.url().includes("seller-jp.tiktok.com/affiliate/landing")) ||
    pages.find((item) => item.url().startsWith("https://")) ||
    pages[0];

  if (!page) {
    const context = browser.contexts()[0];
    page = await context.newPage();
  }

  if (!page.url().startsWith("http")) {
    await page.goto("https://seller-jp.tiktok.com/affiliate/landing?shop_region=JP", {
      waitUntil: "domcontentloaded",
      timeout: 45000,
    });
  }

  page = await enterAffiliateCenterFromSeller(page, browser);

  const directPage = await gotoSampleRequestUrls(page, findShopId(await getAllPages(browser)) || "");
  if (directPage) return directPage;

  const clicked = await clickSampleRequestsMenu(page);
  if (clicked.ok) {
    await page.waitForTimeout(5000);
    pages = await getAllPages(browser);
    page = (await findSampleRequestsPage(pages)) || page;
    if (looksLikeSampleRequestsPage(await getBodyText(page, 3000), page.url())) return page;
  }

  const shopId = findShopId(await getAllPages(browser));
  if (shopId) {
    const shopPage = await gotoSampleRequestUrls(page, shopId);
    if (shopPage) return shopPage;
  }

  throw new Error("没有找到样品申请页面，请先在 Hubstudio 浏览器里打开 TikTok Shop 联盟中心的样品申请页后重试");
}

async function extractSampleRequests(page, { brand, limit }) {
  await page
    .evaluate(async () => {
      const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
      const text = String(document.body.innerText || document.body.textContent || "");
      if (
        (text.includes("预计发布率") && text.includes("销量") && text.includes("条申请")) ||
        (text.includes("推定投稿率") && text.includes("販売量") && text.includes("リクエスト")) ||
        ((text.includes("Estimated publish rate") || text.includes("Est. publish rate") || text.includes("Publish rate")) &&
          (text.includes("Sales") || text.includes("GMV")) &&
          /requests?/i.test(text))
      ) {
        return;
      }
      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      const reviewTab = tabs.find((tab) =>
        ["待审核", "レビュー待ち", "Pending review", "Review pending", "Awaiting review", "Pending approval"].some((label) =>
          String(tab.innerText || tab.textContent || "").replace(/\s+/g, " ").trim().startsWith(label)
        )
      );
      if (reviewTab) {
        reviewTab.click();
        await delay(2500);
      }
    })
    .catch(() => {});

  await page
    .waitForFunction(
      () => {
        const text = String(document.body.innerText || document.body.textContent || "");
        return text.includes("条申请") || text.includes("件申請") || text.includes("件のリクエスト") || /requests?/i.test(text);
      },
      { timeout: 30000 }
    )
    .catch(() => {});
  await page.waitForTimeout(1000);

  const domRequests = await page.evaluate(
    async ({ requestBrand, requestLimit }) => {
      const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
      const normalize = (value) =>
        String(value || "")
          .replace(/\s+/g, " ")
          .trim();
      const compact = (value) =>
        String(value || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
      const metricToNumber = (value) => {
        const text = normalize(value).replace(/,/g, "");
        if (!text || text === "-") return 0;
        const match = text.match(/\d+(?:\.\d+)?/);
        if (!match) return 0;
        const multiplier = text.includes("万") ? 10000 : 1;
        return Math.round(Number(match[0]) * multiplier);
      };
      const isVisible = (element) => {
        const style = window.getComputedStyle(element);
        const rect = element.getBoundingClientRect();
        return style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0;
      };
      const accountOf = (text) => {
        const value = String(text || "");
        const explicit = (value.match(/@[A-Za-z0-9_.-]+/) || [""])[0];
        if (explicit) return explicit;
        const lines = compact(value);
        const candidate = lines.find((line) => {
          const item = String(line || "").trim();
          if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/.test(item)) return false;
          if (/^\d+$/.test(item)) return false;
          if (/^(MIR|OKUYOSHI|HOME|SHOP|SKU|ID)$/i.test(item)) return false;
          return /[a-z]/.test(item) && /[._-]|\d/.test(item);
        });
        return candidate ? `@${candidate}` : "";
      };
      const creatorFromText = (text) => {
        const lines = compact(text).filter((line) => line && !line.startsWith("ID:") && !line.startsWith("ID："));
        const account = accountOf(lines.join("\n"));
        const accountValue = account.replace(/^@/, "");
        const name =
          lines.find((line) => {
            const item = normalize(line);
            if (!item || item === account || item === accountValue) return false;
            if (accountOf(item) === account) return false;
            if (percentOf(item) || idOf(item) || validOf(item) || statusOf(item)) return false;
            if (/^\d+(?:[,.]\d+)?(?:\s*万)?$/.test(item)) return false;
            if (/条申请|件申請|件のリクエスト|requests?/i.test(item)) return false;
            if (/^(新規|注目クリエイター|New|Featured creator|Featured Creator)$/.test(item)) return false;
            return true;
          }) || "";
        return { account, name };
      };
      const percentOf = (text) => (String(text || "").match(/\d+(?:\.\d+)?\s*%/) || [""])[0].trim();
      const idOf = (text) => {
        const match = String(text || "").match(/\bID[:：]\s*([A-Za-z0-9_-]+)/i);
        return match ? match[1] : "";
      };
      const validOf = (text) =>
        (
          String(text || "").match(/逾期|已过期|期限切れ|Expired|Overdue/i) ||
          String(text || "").match(/(?:有效期剩余|有效剩余期|剩余|残り|Valid period|Validity period|Valid remaining|Remaining validity|Remaining|Expires in)?\s*\d+\s*(?:天|日|days?|時間|小时|hours?|hrs?)/i) || [""]
        )[0].trim();
      const statusOf = (text) => {
        const value = String(text || "");
        const statusAliases = [
          ["待审核", ["待审核", "レビュー待ち", "Pending review", "Review pending", "Awaiting review", "Pending approval"]],
          ["已同意", ["已同意", "承認済み", "Approved", "Accepted"]],
          ["已拒绝", ["已拒绝", "却下済み", "拒否済み", "Rejected", "Declined"]],
          ["待发货", ["待发货", "発送準備完了", "発送待ち", "Ready to ship", "Pending shipment", "Awaiting shipment"]],
          ["已发货", ["已发货", "発送済み", "Shipped"]],
          ["处理中", ["处理中", "進行中", "In progress", "Processing"]],
          ["已完成", ["已完成", "完了", "Completed"]],
          ["已取消", ["已取消", "キャンセル済み", "Canceled", "Cancelled"]],
        ];
        for (const [status, aliases] of statusAliases) {
          if (aliases.some((alias) => value.includes(alias))) return status;
        }
        return "";
      };
      const cellsOf = (row) => {
        const scoped = Array.from(row.querySelectorAll(":scope > th, :scope > td, :scope > [role='cell'], :scope > [role='gridcell']"));
        return scoped.length ? scoped.filter(isVisible) : Array.from(row.children || []).filter(isVisible);
      };
      const rowsOf = () => Array.from(document.querySelectorAll("tr, [role='row']")).filter(isVisible);
      const isSummaryRow = (row) => {
        const text = normalize(row.innerText || row.textContent || "");
        return Boolean(
          accountOf(text) &&
            !idOf(text) &&
            (text.includes("条申请") || text.includes("件申請") || text.includes("件のリクエスト") || /requests?/i.test(text))
        );
      };
      const creatorFromRow = (row) => {
        const cells = cellsOf(row);
        const cellTexts = cells.map((cell) => cell.innerText || cell.textContent || "");
        const accountCellIndex = cellTexts.findIndex((text) => accountOf(text));
        const accountText = accountCellIndex >= 0 ? cellTexts[accountCellIndex] : (row.innerText || row.textContent || "");
        const lines = compact(accountText);
        const account = accountOf(accountText);
        const creatorIdentity = creatorFromText(accountText);
        if (!account && !creatorIdentity.name) return {};
        const index = lines.findIndex((line) => line.includes(account));
        const accountValue = account.replace(/^@/, "");
        const name = lines
          .slice(Math.max(0, index + 1))
          .find((line) => {
            if (line === account || line === accountValue || accountOf(line) === account) return false;
            if (!line || line.includes("TikTok 达人精选") || line.includes("达人精选")) return false;
            if (["新規", "注目クリエイター", "New", "Featured creator", "Featured Creator"].includes(line)) return false;
            if (
              percentOf(line) ||
              line.includes("円") ||
              line.includes("条申请") ||
              line.includes("件申請") ||
              line.includes("件のリクエスト") ||
              /requests?/i.test(line)
            ) return false;
            if (/^\d+(?:[,.]\d+)?(?:\s*万)?$/.test(line)) return false;
            return true;
          }) || creatorIdentity.name || "";
        const metricText = (offset) => accountCellIndex >= 0 && cells[accountCellIndex + offset]
          ? normalize(cells[accountCellIndex + offset].innerText || cells[accountCellIndex + offset].textContent || "")
          : "";
        return {
          account: account || creatorIdentity.account,
          name,
          followers: metricToNumber(metricText(1)),
          expected_publish_rate: percentOf(metricText(2)),
          gmv_range: metricText(3),
          avg_video_views: metricToNumber(metricText(4)),
        };
      };
      const productSegmentsFromText = (text) => {
        const lines = compact(text).filter(
          (line) =>
            !/^(Product|Products|SKU|Commission|Valid period|Validity period|Valid until|Valid remaining|Remaining validity|Status|Action|Actions)$/i.test(line) &&
            !/^(商品|产品|SKU|佣金|手数料|有效期剩余|有效剩余期|有効期限|状态|状態|ステータス|操作)$/i.test(line)
        );
        const idIndexes = lines
          .map((line, index) => (idOf(line) ? index : -1))
          .filter((index) => index >= 0);
        if (!idIndexes.length) return [];

        return idIndexes.map((idIndex, segmentIndex) => {
          const previousBoundary = segmentIndex > 0 ? idIndexes[segmentIndex - 1] : -1;
          const nextBoundary = idIndexes[segmentIndex + 1] ?? lines.length;
          const product =
            lines
              .slice(previousBoundary + 1, idIndex)
              .reverse()
              .find((line) => {
                if (!line || line.startsWith("ID:") || line.startsWith("ID：")) return false;
                if (line.includes("样品数量") || line.includes("サンプル数量")) return false;
                if (accountOf(line) || line.includes("件のリクエスト") || line.includes("条申请") || line.includes("件申請") || /requests?/i.test(line)) return false;
                if (line.includes("円") || /^\d+(?:[,.]\d+)?(?:\s*万)?$/.test(line)) return false;
                if (["新規", "注目クリエイター", "New", "Featured creator", "Featured Creator"].includes(line)) return false;
                if (percentOf(line) || validOf(line) || statusOf(line)) return false;
                if (String(requestBrand || "") && line.toUpperCase().includes(String(requestBrand).toUpperCase())) return true;
                return line.length > 8 && !/^\d/.test(line);
              }) || "";
          const segment = lines.slice(idIndex, nextBoundary);
          const quantity = segment.find((line) => /样品数量|サンプル(?:数量|数)|Sample quantity/i.test(line)) || "";
          const sku = segment.find((line) => {
            if (!line || line.startsWith("ID:") || line.startsWith("ID：")) return false;
            if (line === product || line === quantity) return false;
            if (line === "-" || /^由\s+.+管理$/.test(line)) return false;
            if (/样品数量|サンプル(?:数量|数)|Sample quantity/i.test(line)) return false;
            if (percentOf(line) || validOf(line) || statusOf(line)) return false;
            if (/^(同意|拒绝|Approve|Reject|Accept|Decline|承認|却下|拒否)$/.test(line)) return false;
            return line.length <= 80 && !line.includes("OKUYOSHI");
          }) || "";
          return {
            product,
            product_id: idOf(lines[idIndex]),
            sku,
            commission: percentOf(segment.join("\n")),
            valid_remaining: validOf(segment.join("\n")),
            sample_status: statusOf(segment.join("\n")) || "待审核",
            notes: quantity,
          };
        });
      };
      const detailRowsAfter = (summaryRow) => {
        const rows = rowsOf();
        const start = rows.indexOf(summaryRow);
        if (start < 0) return [];
        const details = [];
        for (let index = start + 1; index < rows.length; index += 1) {
          const row = rows[index];
          if (isSummaryRow(row)) break;
          const text = row.innerText || row.textContent || "";
          if (idOf(text) && (percentOf(text) || validOf(text) || statusOf(text))) {
            details.push(row);
          }
        }
        return details;
      };
      const directRequestsFromRows = () => {
        const direct = [];
        for (const row of rowsOf()) {
          const cells = cellsOf(row);
          if (cells.length < 6) continue;
          const texts = cells.map((cell) => normalize(cell.innerText || cell.textContent || ""));
          const rowText = texts.join("\n");
          if (!idOf(rowText)) continue;
          if (!texts.some((text) => percentOf(text) || validOf(text) || statusOf(text))) continue;
          if (/^(达人昵称|クリエイター|Creator|粉丝数|Followers|预计发布率|GMV|产品|Product)$/i.test(texts[0])) continue;

          const creator = creatorFromText(texts[0]);
          if (!creator.account && !creator.name) continue;

          const productCellIndex = texts.findIndex((text, index) => index > 0 && idOf(text));
          if (productCellIndex < 0) continue;
          const productDetail = productSegmentsFromText(texts[productCellIndex])[0] || {};
          if (!productDetail.product && !productDetail.product_id) continue;

          const followerText = texts[1] || "";
          const rateText = texts[2] || "";
          const gmvText = texts[3] || "";
          const viewText = texts[4] || "";
          const trailingText = texts.slice(productCellIndex).join("\n");
          direct.push({
            brand: requestBrand,
            platform: "TikTok Shop",
            ...creator,
            followers: metricToNumber(followerText),
            expected_publish_rate: percentOf(rateText),
            gmv_range: gmvText,
            avg_video_views: metricToNumber(viewText),
            ...productDetail,
            commission: productDetail.commission || percentOf(trailingText),
            valid_remaining: productDetail.valid_remaining || validOf(trailingText),
            sample_status: productDetail.sample_status || statusOf(trailingText) || "待审核",
          });
        }
        return direct;
      };
      const clickSummaryRow = (summaryRow) => {
        const cells = cellsOf(summaryRow);
        const expandCell = cells.find((cell) => /条申请|件申請|件のリクエスト|requests?/i.test(cell.innerText || cell.textContent || ""));
        if (!expandCell) return false;
        const target = expandCell.querySelector("button, [role='button'], img, svg") || expandCell;
        target.click();
        return true;
      };
      const visibleTextForCreator = (account) => {
        const lines = compact(document.body.innerText || document.body.textContent || "");
        const start = lines.findIndex((line) => line.includes(account));
        if (start < 0) return "";
        let end = lines.length;
        for (let index = start + 1; index < lines.length; index += 1) {
          const nextAccount = accountOf(lines[index]);
          if (nextAccount && nextAccount !== account) {
            end = index;
            break;
          }
        }
        return lines.slice(start, end).join("\n");
      };
      const scrollNext = () => {
        const scrollables = Array.from(document.querySelectorAll("div, main, section"))
          .filter((element) => {
            if (!isVisible(element)) return false;
            const style = window.getComputedStyle(element);
            return (
              element.scrollHeight > element.clientHeight + 80 &&
              ["auto", "scroll"].includes(style.overflowY)
            );
          })
          .sort((a, b) => b.clientHeight * b.clientWidth - a.clientHeight * a.clientWidth);
        const target = scrollables.find((element) => element.querySelector("tr, [role='row']")) || document.scrollingElement;
        if (!target) return false;
        const before = target.scrollTop;
        target.scrollTop = before + Math.max(420, Math.floor(target.clientHeight * 0.8));
        return target.scrollTop !== before;
      };

      const requests = [];
      const processed = new Set();
      for (const request of directRequestsFromRows()) {
        requests.push(request);
        if (requests.length >= requestLimit) break;
      }
      if (requests.length >= requestLimit) return requests;

      for (let pass = 0; pass < 50 && requests.length < requestLimit; pass += 1) {
        const summaries = rowsOf().filter(isSummaryRow).map((row) => creatorFromRow(row));
        let touchedNewSummary = false;

        for (const creator of summaries) {
          if (!creator.account || processed.has(creator.account)) continue;
          const summaryRow = rowsOf().find((row) => {
            const rowCreator = creatorFromRow(row);
            return rowCreator.account === creator.account;
          });
          if (!summaryRow) continue;
          touchedNewSummary = true;

          let detailRows = detailRowsAfter(summaryRow);
          if (!detailRows.length && clickSummaryRow(summaryRow)) {
            await delay(700);
            const refreshedSummary = rowsOf().find((row) => {
              const rowCreator = creatorFromRow(row);
              return rowCreator.account === creator.account;
            });
            detailRows = refreshedSummary ? detailRowsAfter(refreshedSummary) : [];
          }

          for (const detailRow of detailRows) {
            for (const detail of productSegmentsFromText(detailRow.innerText || detailRow.textContent || "")) {
              if (!detail.product && !detail.product_id) continue;
              requests.push({
                brand: requestBrand,
                platform: "TikTok Shop",
                ...creator,
                ...detail,
              });
              if (requests.length >= requestLimit) break;
            }
            if (requests.length >= requestLimit) break;
          }

          for (const detail of productSegmentsFromText(visibleTextForCreator(creator.account))) {
            if (!detail.product && !detail.product_id) continue;
            requests.push({
              brand: requestBrand,
              platform: "TikTok Shop",
              ...creator,
              ...detail,
            });
            if (requests.length >= requestLimit) break;
          }

          processed.add(creator.account);
          if (requests.length >= requestLimit) break;
        }

        if (requests.length >= requestLimit) break;
        const moved = scrollNext();
        if (!moved && !touchedNewSummary) break;
        await delay(800);
      }

      for (const summaryRow of rowsOf().filter(isSummaryRow)) {
        const creator = creatorFromRow(summaryRow);
        if (!creator.account) continue;
        for (const detail of productSegmentsFromText(visibleTextForCreator(creator.account))) {
          if (!detail.product && !detail.product_id) continue;
          requests.push({
            brand: requestBrand,
            platform: "TikTok Shop",
            ...creator,
            ...detail,
          });
          if (requests.length >= requestLimit) break;
        }
        if (requests.length >= requestLimit) break;
      }

      return requests;
    },
    { requestBrand: brand, requestLimit: limit }
  );
  if (domRequests.length) {
    const dedupedDomRequests = dedupeSampleRequests(domRequests, limit);
    if (dedupedDomRequests.length) return dedupedDomRequests;
  }
  const text = await getBodyText(page, 30000);
  return extractSampleRequestsFromText(text, { brand, limit });
}

async function approveSampleRequest(page, args) {
  const account = String(args.account || "").trim();
  const product = String(args.sampleProduct || args.product || "").trim();
  const productId = String(args.sampleProductId || args.productId || "").trim();
  const sku = String(args.sampleProductSku || args.sku || "").trim();
  if (!account) {
    throw new Error("缺少达人账号，无法同步同意样品申请");
  }
  if (!product && !productId && !sku) {
    throw new Error("缺少产品 ID / SKU / 产品名，无法安全定位样品申请");
  }

  await closeOpenModals(page);
  await page
    .evaluate(async () => {
      const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
      const labels = [
        "待审核",
        "レビュー待ち",
        "Pending review",
        "Review pending",
        "Awaiting review",
        "Pending approval",
      ];
      const tabs = Array.from(document.querySelectorAll('[role="tab"], button, [role="button"]'));
      const tab = tabs.find((node) => {
        const text = String(node.innerText || node.textContent || "")
          .replace(/\s+/g, " ")
          .trim();
        return labels.some((label) => text.startsWith(label));
      });
      if (tab) {
        tab.click();
        await delay(2500);
      }
    })
    .catch(() => {});

  await page.waitForTimeout(1000);
  const result = await page.evaluate(
    async ({ targetAccount, targetProduct, targetProductId, targetSku }) => {
      const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
      const normalize = (value) =>
        String(value || "")
          .replace(/\s+/g, " ")
          .trim();
      const lower = (value) => normalize(value).toLowerCase();
      const isVisible = (element) => {
        const style = window.getComputedStyle(element);
        const rect = element.getBoundingClientRect();
        return (
          style.display !== "none" &&
          style.visibility !== "hidden" &&
          rect.width > 0 &&
          rect.height > 0
        );
      };
      const accountVariants = (account) => {
        const value = normalize(account);
        if (!value) return [];
        return value.startsWith("@") ? [value, value.slice(1)] : [value, `@${value}`];
      };
      const accountKeys = accountVariants(targetAccount).map(lower).filter(Boolean);
      const approveLabels = [
        "同意",
        "批准",
        "通过",
        "承認",
        "承認する",
        "承諾",
        "Approve",
        "Approved",
        "Accept",
        "Agree",
      ];
      const rejectLabels = ["拒绝", "拒否", "Reject", "Decline", "Cancel", "取消", "キャンセル"];
      const confirmLabels = ["确认", "确定", "同意", "批准", "承認", "Approve", "Confirm", "OK"];
      const approvedLabels = ["已同意", "已批准", "承認済み", "Approved", "Accepted"];
      const accountOf = (text) => (String(text || "").match(/@[A-Za-z0-9_.-]+/) || [""])[0];
      const idOf = (text) => {
        const match = String(text || "").match(/\bID[:：]\s*([A-Za-z0-9_-]+)/i);
        return match ? match[1] : "";
      };
      const rowsOf = () => Array.from(document.querySelectorAll("tr, [role='row']")).filter(isVisible);
      const cellsOf = (row) => {
        const scoped = Array.from(
          row.querySelectorAll(":scope > th, :scope > td, :scope > [role='cell'], :scope > [role='gridcell']")
        );
        return scoped.length ? scoped.filter(isVisible) : Array.from(row.children || []).filter(isVisible);
      };
      const textOf = (node) => normalize(node.innerText || node.textContent || node.getAttribute("aria-label") || "");
      const textHas = (text, value) => {
        const key = lower(value);
        return Boolean(key && lower(text).includes(key));
      };
      const hasAccount = (text) => accountKeys.some((key) => lower(text).includes(key));
      const hasProduct = (text) => {
        if (targetProductId && textHas(text, targetProductId)) return true;
        if (targetSku && textHas(text, targetSku)) return true;
        if (targetProduct && targetProduct.length >= 5 && textHas(text, targetProduct)) return true;
        return false;
      };
      const hasApprovedStatus = (text) =>
        approvedLabels.some((label) => lower(text).includes(lower(label)));
      const isSummaryRow = (row) => {
        const text = textOf(row);
        return Boolean(
          hasAccount(text) &&
            !idOf(text) &&
            (text.includes("条申请") ||
              text.includes("件申請") ||
              text.includes("件のリクエスト") ||
              /requests?/i.test(text))
        );
      };
      const creatorFromRow = (row) => {
        const cells = cellsOf(row);
        const cellTexts = cells.map(textOf);
        const accountCellIndex = cellTexts.findIndex((text) => accountOf(text));
        const accountText = accountCellIndex >= 0 ? cellTexts[accountCellIndex] : textOf(row);
        return { account: accountOf(accountText), text: accountText };
      };
      const clickSummaryRow = (summaryRow) => {
        const cells = cellsOf(summaryRow);
        const expandCell = cells.find((cell) => /条申请|件申請|件のリクエスト|requests?/i.test(textOf(cell)));
        if (!expandCell) return false;
        const target = expandCell.querySelector("button, [role='button'], img, svg") || expandCell;
        target.click();
        return true;
      };
      const detailRowsAfter = (summaryRow) => {
        const rows = rowsOf();
        const start = rows.indexOf(summaryRow);
        if (start < 0) return [];
        const details = [];
        for (let index = start + 1; index < rows.length; index += 1) {
          const row = rows[index];
          if (isSummaryRow(row)) break;
          const text = textOf(row);
          if (idOf(text) || hasProduct(text)) details.push(row);
        }
        return details;
      };
      const approveButtonIn = (row) => {
        const buttons = Array.from(row.querySelectorAll("button, [role='button'], a, .arco-btn")).filter(isVisible);
        return buttons.find((button) => {
          const text = textOf(button);
          if (!text) return false;
          if (rejectLabels.some((label) => lower(text).includes(lower(label)))) return false;
          return approveLabels.some((label) => lower(text) === lower(label) || lower(text).includes(lower(label)));
        });
      };
      const clickConfirmIfPresent = async () => {
        await delay(700);
        const modals = Array.from(document.querySelectorAll("[role='dialog'], .arco-modal, [class*='modal']")).filter(isVisible).reverse();
        for (const modal of modals) {
          const buttons = Array.from(modal.querySelectorAll("button, [role='button'], .arco-btn")).filter(isVisible);
          const button = buttons.find((node) => {
            const text = textOf(node);
            if (!text) return false;
            if (rejectLabels.some((label) => lower(text).includes(lower(label)))) return false;
            return confirmLabels.some((label) => lower(text) === lower(label) || lower(text).includes(lower(label)));
          });
          if (button) {
            button.click();
            await delay(1500);
            return true;
          }
        }
        return false;
      };
      const scrollNext = () => {
        const scrollables = Array.from(document.querySelectorAll("div, main, section"))
          .filter((element) => {
            if (!isVisible(element)) return false;
            const style = window.getComputedStyle(element);
            return (
              element.scrollHeight > element.clientHeight + 80 &&
              ["auto", "scroll"].includes(style.overflowY)
            );
          })
          .sort((a, b) => b.clientHeight * b.clientWidth - a.clientHeight * a.clientWidth);
        const target = scrollables.find((element) => element.querySelector("tr, [role='row']")) || document.scrollingElement;
        if (!target) return false;
        const before = target.scrollTop;
        target.scrollTop = before + Math.max(420, Math.floor(target.clientHeight * 0.8));
        return target.scrollTop !== before;
      };
      const targetRows = async () => {
        const rows = rowsOf();
        const direct = rows.filter((row) => {
          const text = textOf(row);
          return hasAccount(text) && hasProduct(text);
        });
        const directWithAction = direct.filter((row) => approveButtonIn(row) || hasApprovedStatus(textOf(row)));
        if (directWithAction.length) return directWithAction;

        const summaryRows = rows.filter(isSummaryRow).filter((row) => hasAccount(textOf(row)));
        for (const summaryRow of summaryRows) {
          let details = detailRowsAfter(summaryRow);
          if (!details.length && clickSummaryRow(summaryRow)) {
            await delay(900);
            const refreshedSummary = rowsOf().find((row) => {
              const creator = creatorFromRow(row);
              return isSummaryRow(row) && hasAccount(creator.text || textOf(row));
            });
            details = refreshedSummary ? detailRowsAfter(refreshedSummary) : [];
          }
          const matches = details.filter((row) => hasProduct(textOf(row)));
          if (matches.length) return matches;
        }
        return [];
      };

      for (let pass = 0; pass < 60; pass += 1) {
        const rows = await targetRows();
        let foundTargetWithoutButton = false;
        for (const row of rows) {
          const rowText = textOf(row);
          if (hasApprovedStatus(rowText)) {
            return { ok: true, alreadyApproved: true, rowText };
          }
          const button = approveButtonIn(row);
          if (!button) {
            foundTargetWithoutButton = true;
            continue;
          }
          row.scrollIntoView({ block: "center", inline: "center" });
          await delay(300);
          button.click();
          const confirmed = await clickConfirmIfPresent();
          await delay(2200);
          return { ok: true, confirmed, rowText };
        }
        if (foundTargetWithoutButton) {
          return { ok: false, reason: "approve-button-not-found" };
        }
        const moved = scrollNext();
        if (!moved) break;
        await delay(850);
      }

      return { ok: false, reason: "sample-request-not-found" };
    },
    {
      targetAccount: account,
      targetProduct: product,
      targetProductId: productId,
      targetSku: sku,
    }
  );

  if (!result.ok) {
    const reasons = {
      "sample-request-not-found": "没有在 TikTok 样品申请页找到对应达人和产品",
      "approve-button-not-found": "找到了对应样品申请，但没有找到可点击的同意按钮",
    };
    throw new Error(reasons[result.reason] || result.reason || "同步同意样品申请失败");
  }

  return {
    ok: true,
    url: page.url(),
    account,
    sample_product_id: productId,
    sample_product_sku: sku,
    already_approved: Boolean(result.alreadyApproved),
    confirmed: Boolean(result.confirmed),
    message: result.alreadyApproved
      ? "TikTok 样品申请已是同意状态"
      : "已在 TikTok 样品申请页点击同意",
  };
}

async function clickInviteButtonOnDetail(page) {
  for (const label of ["邀请", "招待", "Invite"]) {
    const button = page.getByText(label, { exact: true });
    if ((await button.count()) > 0) {
      await button.first().evaluate((element) => element.click());
      return true;
    }
  }
  return false;
}

async function openInviteFlow(page, args) {
  const account = String(args.account || "").trim();
  if (!account) {
    throw new Error("Missing creator account for invite");
  }

  await closeOpenModals(page);
  await runKeywordSearch(page, args.query || account, args.searchTarget);
  await waitForAccountsInResults(page, [account]);

  let clicked = await clickInviteButtonNearAccount(page, account);
  if (!clicked.ok) {
    const accountNode = page.locator("text=" + account).first();
    if ((await accountNode.count()) > 0) {
      await accountNode.evaluate((element) => element.click());
      await page.waitForTimeout(4000);
      clicked = (await clickInviteButtonOnDetail(page))
        ? { ok: true, source: "detail-page" }
        : clicked;
    }
  }

  if (!clicked.ok) {
    throw new Error(clicked.reason || "没有找到对应达人邀请入口");
  }

  await page.waitForTimeout(4000);
  const text = await page.locator("body").first().innerText({ timeout: 30000 });
  return {
    ok: true,
    url: page.url(),
    source: clicked.source,
    message: text.includes("取消")
      ? "已打开 Hubstudio 邀请弹窗，请选择商品并确认发送"
      : "已在 Hubstudio 中点击邀请，请在浏览器里完成后续确认",
  };
}

async function openBatchInviteFlow(page, args) {
  const accounts = Array.isArray(args.accounts)
    ? args.accounts.map((item) => String(item || "").trim()).filter(Boolean)
    : [];
  if (!accounts.length) {
    throw new Error("Missing creator accounts for batch invite");
  }
  if (accounts.length > 50) {
    throw new Error("TikTok Shop 每次最多选择 50 位达人");
  }

  await closeOpenModals(page);
  await runKeywordSearch(page, args.query, args.searchTarget);
  await waitForAccountsInResults(page, accounts);
  await clearCreatorSelections(page);

  const results = [];
  for (const account of accounts) {
    results.push(await selectCreatorCardNearAccount(page, account));
  }
  const selected = results.filter((result) => result.ok);
  const missing = results.filter((result) => !result.ok).map((result) => result.account);
  if (!selected.length) {
    throw new Error("没有在当前 Hubstudio 搜索结果里选中任何达人");
  }

  const clicked = await clickBatchInviteButton(page);
  if (!clicked) {
    throw new Error("已选中达人，但没有找到可点击的批量邀请按钮");
  }

  await page.waitForTimeout(4000);
  const invitationName = String(args.invitationName || "").trim();
  let invitationSelection = { ok: false, skipped: true };
  if (invitationName) {
    invitationSelection = await selectInvitationByName(page, invitationName);
    if (!invitationSelection.ok) {
      throw new Error(`没有找到指定邀请：${invitationName}`);
    }
    await page.waitForTimeout(1200);
  }

  let sent = false;
  if (args.confirmSend) {
    const sendResult = await clickFinalInvitationButton(page);
    if (!sendResult.ok) {
      throw new Error(
        sendResult.reason === "final-invite-button-disabled"
          ? "已打开批量邀请窗口，但最终邀请按钮仍不可点击；请确认已选中邀请"
          : "没有找到 Hubstudio 最终邀请按钮"
      );
    }
    sent = true;
    await page.waitForTimeout(4000);
  }

  const actionText = sent
    ? "已发送"
    : invitationSelection.ok
      ? `已选中邀请「${invitationName}」，请确认发送`
      : "请指定或选择邀请后确认发送";
  return {
    ok: true,
    url: page.url(),
    selected_count: selected.length,
    missing_accounts: missing,
    invitation_name: invitationName,
    sent,
    message: missing.length
      ? `${actionText}；${missing.length} 个账号未在当前页找到`
      : `${actionText} ${selected.length} 个达人`,
  };
}

async function main() {
  const args = parseArgs();
  const { chromium } = requirePlaywright();
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${args.debuggingPort}`, {
    timeout: 120000,
  });
  let page;
  try {
    if (args.action === "sampleRequests") {
      page = await ensureSampleRequestsPage(browser);
      await page.bringToFront().catch(() => {});
      await page.waitForLoadState("domcontentloaded", { timeout: 30000 }).catch(() => {});
      await page.waitForTimeout(1500);
      const sampleRequests = await extractSampleRequests(page, {
        brand: args.brand,
        limit: Number(args.limit || 100),
      });
      process.stdout.write(
        JSON.stringify({
          ok: true,
          url: page.url(),
          sample_requests: sampleRequests,
        })
      );
      return;
    }

    if (args.action === "sampleDecision") {
      if (args.decision !== "approve") {
        throw new Error("sampleDecision only supports approve");
      }
      page = await ensureSampleRequestsPage(browser);
      await page.bringToFront().catch(() => {});
      await page.waitForLoadState("domcontentloaded", { timeout: 30000 }).catch(() => {});
      await page.waitForTimeout(1500);
      const result = await approveSampleRequest(page, args);
      process.stdout.write(JSON.stringify(result));
      return;
    }

    page = await ensureCreatorPage(browser);
    await page.waitForLoadState("domcontentloaded", { timeout: 30000 }).catch(() => {});
    await page.waitForTimeout(2000);

    if (args.action === "invite") {
      const result = await openInviteFlow(page, args);
      process.stdout.write(JSON.stringify(result));
      return;
    }

    if (args.action === "batchInvite") {
      const result = await openBatchInviteFlow(page, args);
      process.stdout.write(JSON.stringify(result));
      return;
    }

    await runKeywordSearch(page, args.query, args.searchTarget);

    const bodyText = await page.locator("body").first().innerText({ timeout: 30000 });
    const creators = extractCreators(bodyText, {
      brand: args.brand,
      containerCode: args.containerCode,
      limit: Number(args.limit || 30),
    });
    process.stdout.write(
      JSON.stringify({
        ok: true,
        url: page.url(),
        creators,
      })
    );
  } finally {
    // Let the Node process exit to drop the CDP socket without closing the Hubstudio browser.
  }
}

main().then(() => {
  process.exit(0);
}).catch((error) => {
  process.stderr.write(error && error.stack ? error.stack : String(error));
  process.exit(1);
});
