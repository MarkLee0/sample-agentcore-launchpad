import { ExternalLink, KeyRound, PlugZap, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorCallout } from "../../../components/ErrorCallout";
import { mcpConnectApi, type McpConnect } from "../../../lib/api/mcpConnect";
import { useLoad } from "../../hooks";
import { Chip, Notice, PageHead, Panel, Skeleton } from "../../ui";
import { Copyable } from "../agent/Copyable";
import { kiroConfig, kiroTokenConfig } from "./mcpConfig";

/**
 * Configure → MCP access: how a person connects AWS Quick, Kiro or a script to this
 * console's MCP server. Read-only on purpose — the signing key and the return-URL allow
 * list are set on the host (`mcp-server/deploy/assertion-setup.sh`), never here.
 */
export function V3McpAccess() {
  const { t } = useTranslation();
  const load = useLoad(() => mcpConnectApi.get(), "v3-mcp-access");
  return (
    <div className="v3-reveal" style={{ display: "grid", gap: 16 }} data-testid="v3-mcp-access">
      <PageHead eyebrow={t("v2.nav.groupAdmin")} title={t("v3.mcpAccess.title")} sub={t("v3.mcpAccess.sub")} />
      {load.error && <ErrorCallout error={load.failure ?? load.error} />}
      {load.loading && !load.data && <Panel><Skeleton rows={5} /></Panel>}
      {load.data && <Body data={load.data} />}
    </div>
  );
}

function Body({ data }: { data: McpConnect }) {
  const { t } = useTranslation();
  if (!data.enabled) {
    return (
      <>
        <Notice s="wait">{t("v3.mcpAccess.off")}</Notice>
        {data.setup && <Setup data={data} />}
      </>
    );
  }
  return (
    <>
      {data.you.can_sign_in ? (
        <Notice s="ok">{t("v3.mcpAccess.youCan", { user: data.you.username })}</Notice>
      ) : (
        <Notice s="wait">
          <span data-testid="v3-mcp-privileged">{t("v3.mcpAccess.youCannot", { user: data.you.username })}</span>
        </Notice>
      )}

      <Panel title={<><PlugZap size={15} aria-hidden="true" /> {t("v3.mcpAccess.entries.title")}</>}>
        <table className="v3-table" data-testid="v3-mcp-entries">
          <tbody>
            {data.entries.map((e) => (
              <tr key={e.name}>
                <td style={{ width: 140 }}><Chip s="info">{t(`v3.mcpAccess.entries.${e.name}`)}</Chip></td>
                <td><Copyable value={e.url} label={t(`v3.mcpAccess.entries.${e.name}`)} /></td>
                <td className="v3-mcp-dim">{t(`v3.mcpAccess.entries.${e.name}Hint`)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>

      <Panel title={t("v3.mcpAccess.quick.title")}>
        <ol data-testid="v3-mcp-quick">
          <li>{t("v3.mcpAccess.quick.s1")}</li>
          <li>{t("v3.mcpAccess.quick.s2")}</li>
          <li>{t("v3.mcpAccess.quick.s3")}</li>
          <li>{t("v3.mcpAccess.quick.s4")}</li>
        </ol>
        <p className="v3-mcp-dim">
          <a href="https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.html" target="_blank" rel="noreferrer">
            {t("v3.mcpAccess.quick.doc")} <ExternalLink size={12} aria-hidden="true" />
          </a>
        </p>
      </Panel>

      <Panel title={t("v3.mcpAccess.kiro.title")}>
        <p>{t("v3.mcpAccess.kiro.oauth")}</p>
        <pre className="v3-pre" data-testid="v3-mcp-kiro">{kiroConfig(data.entries)}</pre>
        <p>{t("v3.mcpAccess.kiro.token")}</p>
        <pre className="v3-pre">{kiroTokenConfig(data.entries)}</pre>
        <p className="v3-mcp-dim">
          <a href="https://kiro.dev/docs/mcp/configuration/" target="_blank" rel="noreferrer">
            {t("v3.mcpAccess.kiro.doc")} <ExternalLink size={12} aria-hidden="true" />
          </a>
        </p>
      </Panel>

      <Panel title={<><KeyRound size={15} aria-hidden="true" /> {t("v3.mcpAccess.tokens.title")}</>}>
        <p>{t("v3.mcpAccess.tokens.body")}</p>
        {data.tokens_url && (
          <a className="v3-btn" href={data.tokens_url} target="_blank" rel="noreferrer" data-testid="v3-mcp-tokens">
            {t("v3.mcpAccess.tokens.open")} <ExternalLink size={13} aria-hidden="true" />
          </a>
        )}
      </Panel>

      <Panel title={<><ShieldCheck size={15} aria-hidden="true" /> {t("v3.mcpAccess.boundary.title")}</>}>
        <ul>
          <li>{t("v3.mcpAccess.boundary.decisions")}</li>
          <li>{t("v3.mcpAccess.boundary.admin")}</li>
          <li>{t("v3.mcpAccess.boundary.sameRights")}</li>
          <li>{data.sso_accounts ? t("v3.mcpAccess.boundary.ssoOn") : t("v3.mcpAccess.boundary.ssoOff")}</li>
        </ul>
      </Panel>

      {data.setup && <Setup data={data} />}
    </>
  );
}

/** What an administrator needs to check on the backend side; key ids only. */
function Setup({ data }: { data: McpConnect }) {
  const { t } = useTranslation();
  const s = data.setup!;
  const none = t("v3.mcpAccess.setup.none");
  return (
    <Panel title={t("v3.mcpAccess.setup.title")} signal={data.enabled ? "ok" : "wait"}>
      <table className="v3-table" data-testid="v3-mcp-setup">
        <tbody>
          <tr><th>{t("v3.mcpAccess.setup.keys")}</th><td className="mono">{s.assertion_key_ids.join(", ") || none}</td></tr>
          <tr><th>{t("v3.mcpAccess.setup.redirects")}</th><td className="mono">{s.redirect_uris.join(", ") || none}</td></tr>
          <tr><th>{t("v3.mcpAccess.setup.sso")}</th><td className="mono">{s.sso_providers.join(", ") || none}</td></tr>
        </tbody>
      </table>
      <p className="v3-mcp-dim">{t("v3.mcpAccess.setup.howTo")}</p>
    </Panel>
  );
}
