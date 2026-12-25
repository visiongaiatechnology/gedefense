// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package main

// V7 UI contract, part 2/3: v7-i18n.js defines the same complete key set in
// de/en/ru/zh-CN, localises Studio/gallery/onboarding for real, and every key
// is referenced by v7-switcher.js (fallback de). Shared helpers live in
// web_v7_assets_contract_test.go.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

var v7I18nKeyPattern = regexp.MustCompile(`['"](?:v7:)?((?:studio|model|preset|onboard|news|home|nav|login|preconfig|guardian)\.[A-Za-z0-9.-]+)['"]`)
var v7I18nAttrPattern = regexp.MustCompile(`data-v7-i18n(?:-[a-z-]+)?="([^"]+)"`)

// TestV7I18nCatalogsAreLocalisedAndCoverSwitcherKeys proves full de/en/ru/zh-CN
// parity, real localisation (not a copy of German), and that every key in the
// map is referenced by v7-switcher.js while every switcher key exists.
func TestV7I18nCatalogsAreLocalisedAndCoverSwitcherKeys(t *testing.T) {
	t.Parallel()
	catalogs := v7Catalogs(t)
	wantLanguages := []string{"de", "en", "ru", "zh-CN"}

	if len(catalogs) != len(wantLanguages) {
		keys := make([]string, 0, len(catalogs))
		for key := range catalogs {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		t.Fatalf("v7-i18n languages = %v, want %v", keys, wantLanguages)
	}
	de, ok := catalogs["de"]
	if !ok {
		t.Fatal("v7-i18n.js has no German fallback catalogue")
	}
	if len(de) < 55 {
		t.Fatalf("German catalogue exposes only %d keys; the scan looks wrong", len(de))
	}
	for _, language := range wantLanguages {
		catalog, ok := catalogs[language]
		if !ok {
			t.Fatalf("v7-i18n.js lacks the %q catalogue", language)
		}
		if len(catalog) != len(de) {
			t.Errorf("%s has %d keys, de has %d", language, len(catalog), len(de))
		}
		for key := range de {
			localised, present := catalog[key]
			if !present {
				t.Errorf("%s is missing key %q", language, key)
				continue
			}
			if strings.TrimSpace(localised) == "" {
				t.Errorf("%s defines an empty value for %q", language, key)
			}
		}
		for key := range catalog {
			if _, present := de[key]; !present {
				t.Errorf("%s has extra key %q not present in de", language, key)
			}
		}
	}

	// Real translations: allow product names and a handful of shared terms, but
	// not a wholesale copy of German.
	maxIdentical := map[string]int{"en": 20, "ru": 10, "zh-CN": 10}
	for _, language := range []string{"en", "ru", "zh-CN"} {
		identical := 0
		for key, value := range de {
			if catalogs[language][key] == value {
				identical++
			}
		}
		if identical > maxIdentical[language] {
			t.Errorf("%s repeats %d German values verbatim (max %d); catalogue looks untranslated", language, identical, maxIdentical[language])
		}
	}

	// Localised spot checks for every surface the task names: Studio, gallery,
	// presets, errors, hints, a11y labels and the What's-new modal.
	checks := []struct {
		key  string
		want map[string]string
	}{
		{"onboard.title", map[string]string{"de": "Wähle", "en": "Choose", "ru": "Выберите", "zh-CN": "选择"}},
		{"onboard.cta", map[string]string{"de": "Auswahl speichern", "en": "Save selection", "ru": "Сохранить выбор", "zh-CN": "保存选择"}},
		{"onboard.hint", map[string]string{"de": "Design-Studio", "en": "design studio", "ru": "студии дизайна", "zh-CN": "设计工作室"}},
		{"onboard.close", map[string]string{"de": "Schließen", "en": "Close", "ru": "Закрыть", "zh-CN": "关闭"}},
		{"studio.gallery", map[string]string{"de": "Galerie", "en": "Gallery", "ru": "Галерея", "zh-CN": "画廊"}},
		{"studio.logoTooLarge", map[string]string{"de": "2 MB", "en": "2 MB", "ru": "2 МБ", "zh-CN": "2 MB"}},
		{"studio.logoWrongType", map[string]string{"de": "PNG", "en": "PNG", "ru": "PNG", "zh-CN": "PNG"}},
		{"studio.toggleAria", map[string]string{"de": "Design-Studio", "en": "design studio", "ru": "студию дизайна", "zh-CN": "设计工作室"}},
		{"model.sovereign.tag", map[string]string{"de": "Empfohlen", "en": "Recommended", "ru": "Рекомендуемый", "zh-CN": "推荐"}},
		{"model.original.sub", map[string]string{"de": "Command-Center", "en": "command-center", "ru": "командного", "zh-CN": "指挥中心"}},
		{"preset.iris", map[string]string{"de": "Iris", "en": "Iris", "ru": "Ирис", "zh-CN": "鸢尾紫"}},
		{"news.classic.title", map[string]string{"de": "erhalten", "en": "available", "ru": "остаётся", "zh-CN": "保留"}},
		{"news.watermark.desc", map[string]string{"de": "kein Upload", "en": "no upload", "ru": "без загрузки", "zh-CN": "不上传"}},
	}
	for _, check := range checks {
		for language, substring := range check.want {
			value := catalogs[language][check.key]
			if !strings.Contains(value, substring) {
				t.Errorf("%s[%q] = %q lacks %q", language, check.key, value, substring)
			}
		}
	}

	// Reference coverage: literal keys in V7 UI scripts (including dynamic
	// nameKey/tagKey/subKey, preset keys and the WHATS_NEW base slugs) must exist;
	// and no catalogue key may be dead.
	var v7Sources strings.Builder
	for _, name := range []string{
		"js/navigation.js",
		"v7-switcher.js",
		"v7-admin-overview.js",
		"v7-admin-overview-data.js",
		"v7-admin-overview-modules.js",
		"v7-nav-accordion.js",
		"v7-login-ux.js",
		"v7-preconfig.js",
		"v7-guardian.js",
	} {
		v7Sources.WriteString(embeddedWebFile(t, name))
		v7Sources.WriteByte('\n')
	}
	switcher := v7Sources.String()
	referenced := map[string]bool{}
	for _, match := range v7I18nAttrPattern.FindAllStringSubmatch(embeddedWebFile(t, "index.html"), -1) {
		key := match[1]
		if _, present := de[key]; present {
			referenced[key] = true
		} else {
			t.Errorf("index.html data-v7-i18n references missing v7-i18n key %q", key)
		}
	}
	for _, match := range v7I18nKeyPattern.FindAllStringSubmatch(switcher, -1) {
		key := match[1]
		if _, present := de[key]; present {
			referenced[key] = true
			continue
		}
		if _, present := de[key+".title"]; present {
			referenced[key+".title"] = true
			referenced[key+".desc"] = true
			continue
		}
		t.Errorf("v7 UI scripts reference missing v7-i18n key %q", key)
	}
	// Keys belonging to the gateway login template (rendered server-side by routes_proxy.go)
	// are consumed by v7-login-ux.js / login markup via data-v7-i18n attributes.
	if len(referenced) < len(de) {
		var unused []string
		for key := range de {
			if !referenced[key] && !strings.HasPrefix(key, "login.") && !strings.HasPrefix(key, "preconfig.p.") {
				unused = append(unused, key)
			}
		}
		sort.Strings(unused)
		if len(unused) > 0 {
			t.Errorf("v7-i18n keys never referenced by V7 UI scripts: %v", unused)
		}
	}
	for _, key := range []string{
		"studio.accentColors", "studio.logoTooLarge", "studio.logoWrongType", "studio.logoReadFailed",
		"studio.position", "studio.posCorner", "studio.posCenter", "studio.posOff",
		"studio.toggleAria", "studio.panelAria", "studio.modelGroupAria", "studio.presetsAria",
		"onboard.newsTitle", "model.sovereign.sub", "preset.sapphire", "news.redhard.desc",
	} {
		if !referenced[key] {
			t.Errorf("the reference scan did not see required key %q", key)
		}
	}

	// The i18n file itself must carry the documented language sources and the
	// three classic data attributes used by the switcher.
	i18nSource := embeddedWebFile(t, "v7-i18n.js")
	for _, marker := range []string{
		"window.GeDefenseV7I18n", "FALLBACK_LANGUAGE = 'de'", "'gedefense.language'",
		"localStorage", "document.documentElement", "zh-CN", "normalizeLanguage",
		"data-v7-i18n-aria", "data-v7-i18n-title", "text: text", "apply: apply",
	} {
		if !strings.Contains(i18nSource, marker) {
			t.Errorf("v7-i18n.js lost the i18n contract marker %q", marker)
		}
	}
}
