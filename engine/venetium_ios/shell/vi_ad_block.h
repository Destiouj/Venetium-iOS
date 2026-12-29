// Copyright 2026 The Venetium-iOS Authors. GPL-3.0 (see LICENSE).
//
// The built-in ad and tracker blocker:
// 1. EasyList + EasyPrivacy via Chromium's subresource_filter (URL/path rules),
//    when "easylist" is enabled in Settings -> Filter lists.
// 2. Milla-style AuBL 48-bit sorted domain hash lists (HaGeZi Light/Normal/
//    Pro/Pro++/Threat Intel Mini + uBlock Origin uAssets), plus optional user
//    lists (allow.txt, block.txt, *.aubl) in VI_DOCUMENTS/blocklists/.
// 3. Subresource, WebSocket, subframe, and optional main-frame ad redirect /
//    pop-up blocking, with first-party exemption (PSL) and per-site toggle.

#ifndef VENETIUM_IOS_SHELL_VI_AD_BLOCK_H_
#define VENETIUM_IOS_SHELL_VI_AD_BLOCK_H_

#include <memory>
#include <set>
#include <string>
#include <vector>

#include <stdint.h>

#include "base/containers/span.h"
#include "base/memory/scoped_refptr.h"
#include "base/no_destructor.h"
#include "base/synchronization/lock.h"
#include "base/thread_annotations.h"

class GURL;

namespace content {
class NavigationThrottleRegistry;
class RenderFrame;
}  // namespace content

namespace subresource_filter {
class MemoryMappedRuleset;
}  // namespace subresource_filter

namespace venetium {

struct DomainBlockState;

struct AdBlockListInfo {
  std::string id;
  std::string title;
  uint32_t blocks = 0;
  uint32_t allows = 0;
  uint32_t bytes = 0;
  bool available = false;
};

class AdBlock {
 public:
  static AdBlock* Get();

  AdBlock(const AdBlock&) = delete;
  AdBlock& operator=(const AdBlock&) = delete;

  // At the browser's start (UI thread): loads EasyList/EasyPrivacy and the
  // currently enabled AuBL domain blocklists off the UI thread.
  void Load();

  // Settings from VIStore (any thread).
  void SetEnabled(bool enabled);
  void SetAllowedSites(std::set<std::string> sites);
  void SetEnabledLists(std::set<std::string> list_ids);
  void SetBlockMainFrame(bool block);

  // Whether a page of |top_url|'s site has its ads blocked.
  bool BlocksOn(const GURL& top_url);
  bool IsEasyListEnabled();
  bool BlocksMainFrame();

  // Checks Milla-style AuBL domain lists + user allow.txt/block.txt.
  // For subresources/subframes (is_main_frame == false), first-party hosts
  // (same registrable domain as top_url) are exempt.
  // For main-frame navigations (is_main_frame == true), blocks listed ad /
  // pop-up domains when BlockMainFrame is enabled.
  bool IsDomainBlocked(const GURL& target,
                       const GURL& top_url,
                       bool is_main_frame,
                       std::string* matched_list = nullptr);

  // Metadata for all built-in filter lists (for Settings -> Filter lists).
  std::vector<AdBlockListInfo> AvailableLists();

  // The EasyList/EasyPrivacy ruleset, or null if not loaded or disabled.
  scoped_refptr<const subresource_filter::MemoryMappedRuleset>
  RulesetForRenderer();
  base::span<const uint8_t> RulesetData();

  int blocked_count();
  void CountBlocked();

 private:
  friend class base::NoDestructor<AdBlock>;

  AdBlock();
  ~AdBlock();

  void ReloadDomainLists();
  void LoadedRuleset(scoped_refptr<subresource_filter::MemoryMappedRuleset> ruleset);
  void LoadedDomainState(std::shared_ptr<const DomainBlockState> state);

  base::Lock lock_;
  const subresource_filter::MemoryMappedRuleset* ruleset_ GUARDED_BY(lock_) =
      nullptr;
  std::shared_ptr<const DomainBlockState> domain_state_ GUARDED_BY(lock_);
  bool enabled_ GUARDED_BY(lock_) = true;
  bool block_main_frame_ GUARDED_BY(lock_) = true;
  bool loaded_called_ GUARDED_BY(lock_) = false;
  std::set<std::string> allowed_sites_ GUARDED_BY(lock_);
  std::set<std::string> enabled_lists_ GUARDED_BY(lock_);
  int blocked_count_ GUARDED_BY(lock_) = 0;
};

void CreateAdBlockAgent(content::RenderFrame* render_frame);
void AddAdBlockThrottle(content::NavigationThrottleRegistry& registry);

}  // namespace venetium

#endif  // VENETIUM_IOS_SHELL_VI_AD_BLOCK_H_
