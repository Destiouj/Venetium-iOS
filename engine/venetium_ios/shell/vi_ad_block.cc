// Copyright 2026 The Venetium-iOS Authors. GPL-3.0 (see LICENSE).

#include "venetium_ios/shell/vi_ad_block.h"

#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#include "base/apple/bundle_locations.h"
#include "base/apple/foundation_util.h"
#include "base/apple/scoped_cftyperef.h"
#include "base/files/file.h"
#include "base/files/file_enumerator.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/logging.h"
#include "base/no_destructor.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/strings/stringprintf.h"
#include "base/strings/sys_string_conversions.h"
#include "base/task/thread_pool.h"
#include "components/subresource_filter/content/renderer/web_document_subresource_filter_impl.h"
#include "components/subresource_filter/core/common/first_party_origin.h"
#include "components/subresource_filter/core/common/indexed_ruleset.h"
#include "components/subresource_filter/core/common/load_policy.h"
#include "components/subresource_filter/core/common/memory_mapped_ruleset.h"
#include "components/subresource_filter/core/mojom/subresource_filter.mojom.h"
#include "components/url_pattern_index/proto/rules.pb.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/navigation_throttle.h"
#include "content/public/browser/navigation_throttle_registry.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/renderer/render_frame.h"
#include "content/public/renderer/render_frame_observer.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "third_party/blink/public/platform/web_security_origin.h"
#include "third_party/blink/public/platform/web_url.h"
#include "third_party/blink/public/web/web_document_loader.h"
#include "third_party/blink/public/web/web_frame.h"
#include "third_party/blink/public/web/web_local_frame.h"
#include "url/gurl.h"
#include "url/origin.h"

namespace venetium {

// ---- Milla-style AuBL v1 compiled 48-bit domain hash list ------------------

namespace {

constexpr size_t kAublHeader = 88;
constexpr size_t kAublHashBytes = 6;
constexpr size_t kAublTitleMax = 64;

uint64_t AuBlockHash(std::string_view s) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (unsigned char c : s) {
    h ^= c;
    h *= 0x100000001b3ULL;
  }
  h ^= h >> 33;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33;
  h *= 0xc4ceb9fe1a85ec53ULL;
  h ^= h >> 33;
  return h >> 16;
}

std::array<uint8_t, 6> Hash48Bytes(uint64_t h) {
  return {
      static_cast<uint8_t>(h >> 40),
      static_cast<uint8_t>(h >> 32),
      static_cast<uint8_t>(h >> 24),
      static_cast<uint8_t>(h >> 16),
      static_cast<uint8_t>(h >> 8),
      static_cast<uint8_t>(h),
  };
}

uint32_t ReadBE32(base::span<const uint8_t> p) {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint16_t ReadBE16(base::span<const uint8_t> p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t Fnv32(base::span<const uint8_t> data) {
  uint32_t h = 2166136261u;
  for (uint8_t b : data) {
    h ^= b;
    h *= 16777619u;
  }
  return h;
}

bool FindHash48(base::span<const uint8_t> entries,
                uint32_t count,
                const std::array<uint8_t, 6>& key) {
  uint32_t lo = 0;
  uint32_t hi = count;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    auto entry = entries.subspan(static_cast<size_t>(mid) * kAublHashBytes,
                                 kAublHashBytes);
    int cmp = 0;
    for (size_t i = 0; i < kAublHashBytes; ++i) {
      if (entry[i] != key[i]) {
        cmp = entry[i] < key[i] ? -1 : 1;
        break;
      }
    }
    if (cmp == 0) {
      return true;
    }
    if (cmp < 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return false;
}

struct AublList {
  std::string id;
  std::string title;
  std::string storage;  // raw file bytes
  uint32_t blocks = 0;
  uint32_t allows = 0;

  base::span<const uint8_t> block_entries() const {
    return base::as_byte_span(storage).subspan(
        kAublHeader, static_cast<size_t>(blocks) * kAublHashBytes);
  }
  base::span<const uint8_t> allow_entries() const {
    return base::as_byte_span(storage).subspan(
        kAublHeader + static_cast<size_t>(blocks) * kAublHashBytes,
        static_cast<size_t>(allows) * kAublHashBytes);
  }
};

bool ParseAublHeader(base::span<const uint8_t> data,
                     uint32_t* out_blocks,
                     uint32_t* out_allows,
                     uint32_t* out_checksum,
                     std::string* out_title) {
  if (data.size() < kAublHeader) {
    return false;
  }
  if (data[0] != 'A' || data[1] != 'u' || data[2] != 'B' || data[3] != 'L') {
    return false;
  }
  if (ReadBE16(data.subspan(4zu, 2zu)) != 1 ||
      ReadBE16(data.subspan(6zu, 2zu)) != kAublHashBytes) {
    return false;
  }
  uint32_t blocks = ReadBE32(data.subspan(8zu, 4zu));
  uint32_t allows = ReadBE32(data.subspan(12zu, 4zu));
  uint32_t checksum = ReadBE32(data.subspan(16zu, 4zu));
  size_t expected =
      kAublHeader +
      (static_cast<size_t>(blocks) + static_cast<size_t>(allows)) *
          kAublHashBytes;
  if (expected != data.size()) {
    return false;
  }
  if (out_blocks) *out_blocks = blocks;
  if (out_allows) *out_allows = allows;
  if (out_checksum) *out_checksum = checksum;
  if (out_title) {
    auto title_bytes = data.subspan(24zu, kAublTitleMax);
    size_t tlen = 0;
    while (tlen < title_bytes.size() && title_bytes[tlen] != 0) {
      ++tlen;
    }
    out_title->assign(reinterpret_cast<const char*>(title_bytes.data()), tlen);
  }
  return true;
}

bool LoadAublFile(const base::FilePath& path,
                  const std::string& id,
                  AublList* out) {
  std::string raw;
  if (!base::ReadFileToString(path, &raw)) {
    return false;
  }
  base::span<const uint8_t> data = base::as_byte_span(raw);
  uint32_t blocks = 0, allows = 0, checksum = 0;
  std::string title;
  if (!ParseAublHeader(data, &blocks, &allows, &checksum, &title)) {
    LOG(WARNING) << "vi: ad block: invalid AuBL header in " << path.value();
    return false;
  }
  if (Fnv32(data.subspan(kAublHeader)) != checksum) {
    LOG(WARNING) << "vi: ad block: AuBL checksum mismatch in " << path.value();
    return false;
  }
  out->id = id;
  out->title = title.empty() ? id : title;
  out->blocks = blocks;
  out->allows = allows;
  out->storage = std::move(raw);
  return true;
}

void LoadUserTextDomains(const base::FilePath& path,
                         std::set<std::string>* out) {
  std::string raw;
  if (!base::ReadFileToString(path, &raw)) {
    return;
  }
  for (std::string_view line : base::SplitStringPiece(
           raw, "\r\n", base::TRIM_WHITESPACE, base::SPLIT_WANT_NONEMPTY)) {
    if (line.empty() || line[0] == '#' || line[0] == '!') {
      continue;
    }
    std::string dom = base::ToLowerASCII(line);
    while (!dom.empty() && dom.back() == '.') {
      dom.pop_back();
    }
    if (dom.size() >= 3 && dom.find('.') != std::string::npos) {
      out->insert(std::move(dom));
    }
  }
}

struct BuiltinCatalogEntry {
  const char* id;
  const char* title;
  const char* filename;  // nullptr for easylist (filters.indexed)
};

constexpr BuiltinCatalogEntry kBuiltinCatalog[] = {
    {"easylist", "EasyList + EasyPrivacy", nullptr},
    {"ublock", "uBlock Origin (uAssets)", "ublock.aubl"},
    {"hagezi-light", "HaGeZi Light", "hagezi-light.aubl"},
    {"hagezi-normal", "HaGeZi Normal", "hagezi-normal.aubl"},
    {"hagezi-pro", "HaGeZi Pro", "hagezi-pro.aubl"},
    {"hagezi-proplus", "HaGeZi Pro++", "hagezi-proplus.aubl"},
    {"hagezi-tif-mini", "HaGeZi Threat Intel (Mini)", "hagezi-tif-mini.aubl"},
};

base::FilePath UserBlocklistsDir() {
  const char* docs = getenv("VI_DOCUMENTS");
  if (!docs || !*docs) {
    return base::FilePath();
  }
  return base::FilePath(docs).AppendASCII("blocklists");
}

}  // namespace

struct DomainBlockState {
  std::vector<AublList> lists;
  std::set<std::string> user_allow;
  std::set<std::string> user_block;
};

namespace {

using subresource_filter::MemoryMappedRuleset;

constexpr char kUmaTag[] = "Venetium";

subresource_filter::mojom::ActivationState Blocking() {
  subresource_filter::mojom::ActivationState state;
  state.activation_level = subresource_filter::mojom::ActivationLevel::kEnabled;
  return state;
}

std::string SiteOf(const GURL& url) {
  std::string host(url.host());
  if (host.rfind("www.", 0) == 0) {
    host = host.substr(4);
  }
  return host;
}

const CFStringRef kCheckedKey = CFSTR("VIAdBlockListsChecked");

std::string FileIdentity(const base::File& file, int checksum) {
  struct stat info;
  if (!file.IsValid() || fstat(file.GetPlatformFile(), &info) != 0) {
    return std::string();
  }
  return base::StringPrintf(
      "%d %llu %lld %lld", checksum,
      static_cast<unsigned long long>(info.st_ino),
      static_cast<long long>(info.st_size),
      static_cast<long long>(info.st_ctimespec.tv_sec));
}

bool WasChecked(const std::string& identity) {
  base::apple::ScopedCFTypeRef<CFPropertyListRef> checked(
      CFPreferencesCopyAppValue(kCheckedKey,
                                kCFPreferencesCurrentApplication));
  CFStringRef string = base::apple::CFCast<CFStringRef>(checked.get());
  return !identity.empty() && string &&
         base::SysCFStringRefToUTF8(string) == identity;
}

void RememberChecked(const std::string& identity) {
  if (!identity.empty()) {
    CFPreferencesSetAppValue(kCheckedKey,
                             base::SysUTF8ToCFStringRef(identity).get(),
                             kCFPreferencesCurrentApplication);
  }
}

scoped_refptr<MemoryMappedRuleset> MapAndVerifyRuleset() {
  base::FilePath dir = base::apple::MainBundlePath().AppendASCII("filters");
  std::string version;
  if (!base::ReadFileToString(dir.AppendASCII("version.txt"), &version)) {
    LOG(WARNING) << "vi: ad block: no lists in " << dir.value();
    return nullptr;
  }
  std::vector<std::string> lines = base::SplitString(
      version, "\n", base::TRIM_WHITESPACE, base::SPLIT_WANT_NONEMPTY);
  int checksum = 0;
  if (lines.size() < 2 || !base::StringToInt(lines[1], &checksum)) {
    LOG(WARNING) << "vi: ad block: no checksum in version.txt";
    return nullptr;
  }
  base::File file(dir.AppendASCII("filters.indexed"),
                  base::File::FLAG_OPEN | base::File::FLAG_READ);
  const std::string identity = FileIdentity(file, checksum);
  scoped_refptr<MemoryMappedRuleset> ruleset =
      MemoryMappedRuleset::CreateAndInitialize(std::move(file));
  if (ruleset && !WasChecked(identity)) {
    if (subresource_filter::IndexedRulesetMatcher::Verify(
            ruleset->data(), checksum, kUmaTag)) {
      RememberChecked(identity);
    } else {
      ruleset = nullptr;
    }
  }
  if (!ruleset) {
    LOG(ERROR) << "vi: ad block: the lists fail their check";
    return nullptr;
  }
  LOG(WARNING) << "vi: ad block: " << lines[0] << ", "
               << ruleset->data().size() / 1024 << " KB";
  return ruleset;
}

std::shared_ptr<const DomainBlockState> LoadDomainBlockState(
    std::set<std::string> enabled_lists) {
  auto state = std::make_shared<DomainBlockState>();
  base::FilePath bundle_dir =
      base::apple::MainBundlePath().AppendASCII("filters");
  uint32_t total_entries = 0;
  size_t total_bytes = 0;

  for (const auto& entry : kBuiltinCatalog) {
    if (!entry.filename || !enabled_lists.contains(entry.id)) {
      continue;
    }
    AublList list;
    if (LoadAublFile(bundle_dir.AppendASCII(entry.filename), entry.id, &list)) {
      total_entries += list.blocks;
      total_bytes += list.storage.size();
      state->lists.push_back(std::move(list));
    }
  }

  // Optional user overrides & custom .aubl files in VI_DOCUMENTS/blocklists/
  base::FilePath user_dir = UserBlocklistsDir();
  if (!user_dir.empty() && base::DirectoryExists(user_dir)) {
    LoadUserTextDomains(user_dir.AppendASCII("allow.txt"), &state->user_allow);
    LoadUserTextDomains(user_dir.AppendASCII("block.txt"), &state->user_block);
    base::FileEnumerator files(user_dir, false, base::FileEnumerator::FILES,
                               FILE_PATH_LITERAL("*.aubl"));
    for (base::FilePath p = files.Next(); !p.empty(); p = files.Next()) {
      AublList list;
      if (LoadAublFile(p, p.BaseName().AsUTF8Unsafe(), &list)) {
        total_entries += list.blocks;
        total_bytes += list.storage.size();
        state->lists.push_back(std::move(list));
      }
    }
  }

  LOG(WARNING) << "vi: ad block: loaded " << state->lists.size()
               << " AuBL lists (" << total_entries << " domains, "
               << total_bytes / 1024 << " KB)";
  return state;
}

bool MatchesTextSet(const std::set<std::string>& set,
                    const std::vector<std::string_view>& candidates) {
  if (set.empty()) {
    return false;
  }
  for (std::string_view c : candidates) {
    if (set.contains(std::string(c))) {
      return true;
    }
  }
  return false;
}

class Filter : public blink::WebDocumentSubresourceFilter {
 public:
  Filter(url::Origin origin,
         GURL top_url,
         subresource_filter::mojom::ActivationState state,
         scoped_refptr<const MemoryMappedRuleset> ruleset)
      : top_url_(std::move(top_url)) {
    if (ruleset) {
      impl_ = std::make_unique<
          subresource_filter::WebDocumentSubresourceFilterImpl>(
          std::move(origin), state, std::move(ruleset), base::DoNothing());
    }
  }

  LoadPolicy GetLoadPolicy(const blink::WebURL& url,
                           network::mojom::RequestDestination destination,
                           subresource_filter::ScopedRule* out_rule) override {
    GURL gurl(url);
    std::string matched;
    if (AdBlock::Get()->IsDomainBlocked(gurl, top_url_,
                                        /*is_main_frame=*/false, &matched)) {
      LOG(INFO) << "vi: ad block: blocked (" << matched << ") " << gurl.spec();
      return kDisallow;
    }
    if (!impl_) {
      return kAllow;
    }
    LoadPolicy policy = impl_->GetLoadPolicy(url, destination, out_rule);
    if (policy == kDisallow) {
      LOG(INFO) << "vi: ad block: blocked " << gurl.spec();
    }
    return policy;
  }

  LoadPolicy GetLoadPolicyForWebSocketConnect(
      const blink::WebURL& url) override {
    GURL gurl(url);
    if (AdBlock::Get()->IsDomainBlocked(gurl, top_url_,
                                        /*is_main_frame=*/false)) {
      return kDisallow;
    }
    return impl_ ? impl_->GetLoadPolicyForWebSocketConnect(url) : kAllow;
  }

  LoadPolicy GetLoadPolicyForWebTransportConnect(
      const blink::WebURL& url) override {
    GURL gurl(url);
    if (AdBlock::Get()->IsDomainBlocked(gurl, top_url_,
                                        /*is_main_frame=*/false)) {
      return kDisallow;
    }
    return impl_ ? impl_->GetLoadPolicyForWebTransportConnect(url) : kAllow;
  }

  void GetDomainSelectors(
      std::vector<std::string_view>& out_selectors) override {
    if (impl_) impl_->GetDomainSelectors(out_selectors);
  }
  bool MaybeHasStyleRule(uint32_t hash) override {
    return impl_ ? impl_->MaybeHasStyleRule(hash) : false;
  }
  void GetSelectorsByClass(
      std::string_view class_name,
      uint32_t hash,
      std::vector<std::string_view>& out_selectors) override {
    if (impl_) impl_->GetSelectorsByClass(class_name, hash, out_selectors);
  }
  void GetSelectorsById(std::string_view id_name,
                        uint32_t hash,
                        std::vector<std::string_view>& out_selectors) override {
    if (impl_) impl_->GetSelectorsById(id_name, hash, out_selectors);
  }
  bool IsDryRun() override { return impl_ ? impl_->IsDryRun() : false; }
  uint64_t GetRulesetId() const override {
    return impl_ ? impl_->GetRulesetId() : 0;
  }
  void ReportDisallowedLoad() override {
    AdBlock::Get()->CountBlocked();
    if (impl_) impl_->ReportDisallowedLoad();
  }
  bool ShouldLogToConsole() override {
    return impl_ ? impl_->ShouldLogToConsole() : false;
  }

 private:
  GURL top_url_;
  std::unique_ptr<subresource_filter::WebDocumentSubresourceFilterImpl> impl_;
};

class Agent : public content::RenderFrameObserver {
 public:
  explicit Agent(content::RenderFrame* render_frame)
      : content::RenderFrameObserver(render_frame) {}

  void DidCreateNewDocument() override {
    blink::WebLocalFrame* frame = render_frame()->GetWebFrame();
    blink::WebDocumentLoader* loader = frame->GetDocumentLoader();
    if (!loader) {
      return;
    }
    url::Origin top = frame->Top()->GetSecurityOrigin();
    GURL top_url = top.GetURL();
    if (!AdBlock::Get()->BlocksOn(top_url)) {
      return;
    }
    scoped_refptr<const MemoryMappedRuleset> ruleset =
        AdBlock::Get()->RulesetForRenderer();
    subresource_filter::mojom::ActivationState state = Blocking();
    if (ruleset) {
      GURL url(loader->GetUrl());
      url::Origin parent =
          frame->Parent()
              ? url::Origin(frame->Parent()->GetSecurityOrigin())
              : url::Origin();
      subresource_filter::IndexedRulesetMatcher matcher(ruleset->data());
      if (matcher.ShouldDisableFilteringForDocument(
              url, parent,
              url_pattern_index::proto::ACTIVATION_TYPE_DOCUMENT)) {
        ruleset = nullptr;
      } else {
        state.generic_blocking_rules_disabled =
            matcher.ShouldDisableFilteringForDocument(
                url, parent,
                url_pattern_index::proto::ACTIVATION_TYPE_GENERICBLOCK);
      }
    }
    loader->SetSubresourceFilter(
        new Filter(frame->GetSecurityOrigin(), std::move(top_url), state,
                   std::move(ruleset)));
  }

  void OnDestruct() override { delete this; }
};

class Throttle : public content::NavigationThrottle {
 public:
  using content::NavigationThrottle::NavigationThrottle;

  ThrottleCheckResult WillStartRequest() override { return Check(); }
  ThrottleCheckResult WillRedirectRequest() override { return Check(); }
  const char* GetNameForLogging() override { return "VenetiumAdBlock"; }

 private:
  ThrottleCheckResult Check() {
    content::NavigationHandle* handle = navigation_handle();
    const GURL& target = handle->GetURL();
    if (!target.SchemeIsHTTPOrHTTPS()) {
      return PROCEED;
    }

    if (handle->IsInMainFrame()) {
      if (!AdBlock::Get()->BlocksMainFrame()) {
        return PROCEED;
      }
      std::string matched;
      if (AdBlock::Get()->IsDomainBlocked(target, GURL(),
                                          /*is_main_frame=*/true, &matched)) {
        AdBlock::Get()->CountBlocked();
        LOG(INFO) << "vi: ad block: blocked main-frame (" << matched << ") "
                  << target.spec();
        return CANCEL_AND_IGNORE;
      }
      return PROCEED;
    }

    content::RenderFrameHost* parent = handle->GetParentFrame();
    if (!parent) {
      return PROCEED;
    }
    GURL top_url = parent->GetMainFrame()->GetLastCommittedURL();
    if (!AdBlock::Get()->BlocksOn(top_url)) {
      return PROCEED;
    }

    std::string matched;
    if (AdBlock::Get()->IsDomainBlocked(target, top_url,
                                        /*is_main_frame=*/false, &matched)) {
      AdBlock::Get()->CountBlocked();
      LOG(INFO) << "vi: ad block: blocked frame (" << matched << ") "
                << target.spec();
      return BLOCK_REQUEST_AND_COLLAPSE;
    }

    base::span<const uint8_t> data = AdBlock::Get()->RulesetData();
    if (data.empty()) {
      return PROCEED;
    }
    subresource_filter::IndexedRulesetMatcher matcher(data);
    if (matcher.GetLoadPolicyForResourceLoad(
            target,
            subresource_filter::FirstPartyOrigin(
                parent->GetLastCommittedOrigin()),
            url_pattern_index::proto::ELEMENT_TYPE_SUBDOCUMENT,
            /*disable_generic_rules=*/false,
            /*out_rule=*/nullptr) != subresource_filter::LoadPolicy::DISALLOW) {
      return PROCEED;
    }
    AdBlock::Get()->CountBlocked();
    LOG(INFO) << "vi: ad block: blocked frame " << target.spec();
    return BLOCK_REQUEST_AND_COLLAPSE;
  }
};

}  // namespace

// static
AdBlock* AdBlock::Get() {
  static base::NoDestructor<AdBlock> instance;
  return instance.get();
}

AdBlock::AdBlock() {
  enabled_lists_ = {"easylist", "ublock", "hagezi-pro", "hagezi-tif-mini"};
}

AdBlock::~AdBlock() = default;

void AdBlock::Load() {
  {
    base::AutoLock hold(lock_);
    loaded_called_ = true;
  }
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&MapAndVerifyRuleset),
      base::BindOnce(&AdBlock::LoadedRuleset, base::Unretained(this)));
  ReloadDomainLists();
}

void AdBlock::ReloadDomainLists() {
  std::set<std::string> lists_copy;
  {
    base::AutoLock hold(lock_);
    if (!loaded_called_) {
      return;
    }
    lists_copy = enabled_lists_;
  }
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&LoadDomainBlockState, std::move(lists_copy)),
      base::BindOnce(&AdBlock::LoadedDomainState, base::Unretained(this)));
}

void AdBlock::LoadedRuleset(scoped_refptr<MemoryMappedRuleset> ruleset) {
  if (!ruleset) {
    return;
  }
  base::AutoLock hold(lock_);
  ruleset_ = ruleset.release();
}

void AdBlock::LoadedDomainState(std::shared_ptr<const DomainBlockState> state) {
  base::AutoLock hold(lock_);
  domain_state_ = std::move(state);
}

void AdBlock::SetEnabled(bool enabled) {
  base::AutoLock hold(lock_);
  enabled_ = enabled;
}

void AdBlock::SetAllowedSites(std::set<std::string> sites) {
  base::AutoLock hold(lock_);
  allowed_sites_ = std::move(sites);
}

void AdBlock::SetEnabledLists(std::set<std::string> list_ids) {
  bool changed = false;
  {
    base::AutoLock hold(lock_);
    if (enabled_lists_ != list_ids) {
      enabled_lists_ = std::move(list_ids);
      changed = true;
    }
  }
  if (changed) {
    ReloadDomainLists();
  }
}

void AdBlock::SetBlockMainFrame(bool block) {
  base::AutoLock hold(lock_);
  block_main_frame_ = block;
}

bool AdBlock::BlocksOn(const GURL& top_url) {
  if (!top_url.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  base::AutoLock hold(lock_);
  bool have_any =
      (ruleset_ && enabled_lists_.contains("easylist")) ||
      (domain_state_ && (!domain_state_->lists.empty() ||
                         !domain_state_->user_block.empty()));
  return enabled_ && have_any && !allowed_sites_.contains(SiteOf(top_url));
}

bool AdBlock::IsEasyListEnabled() {
  base::AutoLock hold(lock_);
  return enabled_ && enabled_lists_.contains("easylist");
}

bool AdBlock::BlocksMainFrame() {
  base::AutoLock hold(lock_);
  return enabled_ && block_main_frame_;
}

bool AdBlock::IsDomainBlocked(const GURL& target,
                              const GURL& top_url,
                              bool is_main_frame,
                              std::string* matched_list) {
  if (!target.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  std::string host = base::ToLowerASCII(target.host());
  while (!host.empty() && host.back() == '.') {
    host.pop_back();
  }
  if (host.empty()) {
    return false;
  }

  std::shared_ptr<const DomainBlockState> state;
  {
    base::AutoLock hold(lock_);
    if (!enabled_ || !domain_state_) {
      return false;
    }
    if (is_main_frame) {
      if (!block_main_frame_ || allowed_sites_.contains(SiteOf(target))) {
        return false;
      }
    } else {
      if (top_url.is_valid() && allowed_sites_.contains(SiteOf(top_url))) {
        return false;
      }
    }
    state = domain_state_;
  }

  // First-party exemption for subresources/subframes (Milla's PSL rule).
  if (!is_main_frame && top_url.is_valid() && top_url.SchemeIsHTTPOrHTTPS()) {
    if (net::registry_controlled_domains::SameDomainOrHost(
            target, top_url,
            net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES)) {
      return false;
    }
  }

  // Walk host -> parent domains down to its registrable domain (never a bare
  // public suffix), matching Milla's exact hierarchy rule.
  std::string reg = net::registry_controlled_domains::GetDomainAndRegistry(
      target, net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  size_t min_len = reg.empty() ? host.size() : reg.size();

  std::vector<std::string_view> candidates;
  std::vector<std::array<uint8_t, 6>> hashes;
  std::string_view cur(host);
  while (cur.size() >= min_len) {
    candidates.push_back(cur);
    hashes.push_back(Hash48Bytes(AuBlockHash(cur)));
    if (cur.size() == min_len) {
      break;
    }
    size_t dot = cur.find('.');
    if (dot == std::string_view::npos) {
      break;
    }
    cur.remove_prefix(dot + 1);
  }

  // Order (same as Milla):
  // 1. Personal allow entries
  if (MatchesTextSet(state->user_allow, candidates)) {
    return false;
  }
  // 2. Personal block entries
  if (MatchesTextSet(state->user_block, candidates)) {
    if (matched_list) *matched_list = "user block.txt";
    return true;
  }
  // 3. Any list's exceptions (allows)
  for (const auto& list : state->lists) {
    if (list.allows == 0) continue;
    for (const auto& h : hashes) {
      if (FindHash48(list.allow_entries(), list.allows, h)) {
        return false;
      }
    }
  }
  // 4. Any list's blocks
  for (const auto& list : state->lists) {
    if (list.blocks == 0) continue;
    for (const auto& h : hashes) {
      if (FindHash48(list.block_entries(), list.blocks, h)) {
        if (matched_list) *matched_list = list.title;
        return true;
      }
    }
  }
  return false;
}

std::vector<AdBlockListInfo> AdBlock::AvailableLists() {
  std::vector<AdBlockListInfo> out;
  base::FilePath bundle_dir =
      base::apple::MainBundlePath().AppendASCII("filters");

  for (const auto& entry : kBuiltinCatalog) {
    AdBlockListInfo info;
    info.id = entry.id;
    info.title = entry.title;
    if (!entry.filename) {
      // EasyList + EasyPrivacy (filters.indexed)
      base::FilePath p = bundle_dir.AppendASCII("filters.indexed");
      base::File f(p, base::File::FLAG_OPEN | base::File::FLAG_READ);
      if (f.IsValid()) {
        int64_t sz = f.GetLength();
        if (sz > 0) {
          info.bytes = static_cast<uint32_t>(sz);
          info.available = true;
        }
      }
    } else {
      base::FilePath p = bundle_dir.AppendASCII(entry.filename);
      base::File f(p, base::File::FLAG_OPEN | base::File::FLAG_READ);
      if (f.IsValid()) {
        int64_t sz = f.GetLength();
        std::array<uint8_t, kAublHeader> hdr{};
        std::optional<size_t> n = f.ReadAtCurrentPos(hdr);
        if (sz >= static_cast<int64_t>(kAublHeader) && n && *n == kAublHeader) {
          base::span<const uint8_t> h(hdr);
          if (h[0] == 'A' && h[1] == 'u' && h[2] == 'B' && h[3] == 'L' &&
              ReadBE16(h.subspan(4zu, 2zu)) == 1 &&
              ReadBE16(h.subspan(6zu, 2zu)) == kAublHashBytes) {
            info.blocks = ReadBE32(h.subspan(8zu, 4zu));
            info.allows = ReadBE32(h.subspan(12zu, 4zu));
            info.bytes = static_cast<uint32_t>(sz);
            info.available = true;
          }
        }
      }
    }
    out.push_back(std::move(info));
  }
  return out;
}

scoped_refptr<const MemoryMappedRuleset> AdBlock::RulesetForRenderer() {
  base::AutoLock hold(lock_);
  if (!enabled_ || !enabled_lists_.contains("easylist")) {
    return nullptr;
  }
  return scoped_refptr<const MemoryMappedRuleset>(ruleset_);
}

base::span<const uint8_t> AdBlock::RulesetData() {
  base::AutoLock hold(lock_);
  if (!enabled_ || !enabled_lists_.contains("easylist") || !ruleset_) {
    return {};
  }
  return ruleset_->data();
}

int AdBlock::blocked_count() {
  base::AutoLock hold(lock_);
  return blocked_count_;
}

void AdBlock::CountBlocked() {
  base::AutoLock hold(lock_);
  ++blocked_count_;
}

void CreateAdBlockAgent(content::RenderFrame* render_frame) {
  new Agent(render_frame);
}

void AddAdBlockThrottle(content::NavigationThrottleRegistry& registry) {
  registry.AddThrottle(std::make_unique<Throttle>(registry));
}

}  // namespace venetium
