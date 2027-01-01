import { useState } from "react";
import { Monitor, Moon, Sun } from "lucide-react";
import { useText } from "./i18n";

const key = "ocp.theme";
const saved = localStorage.getItem(key);
const initial = saved === "dark" || saved === "light" ? saved : "system";
document.documentElement.dataset.theme = initial;

export function Theme() {
  const t = useText();
  const [theme, setTheme] = useState(initial);
  const Icon = theme === "system" ? Monitor : theme === "dark" ? Moon : Sun;
  return (
    <label className="theme" title={t("Theme", "主题")}>
      <Icon />
      <select
        aria-label={t("Theme", "主题")}
        value={theme}
        onChange={(event) => {
          const value = event.target.value;
          document.documentElement.dataset.theme = value;
          setTheme(value);
          localStorage.setItem(key, value);
        }}
      >
        <option value="system">{t("System", "跟随系统")}</option>
        <option value="light">{t("Light", "浅色")}</option>
        <option value="dark">{t("Dark", "深色")}</option>
      </select>
    </label>
  );
}
