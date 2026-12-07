/**
 * Forensics++ (ForensicsPP.com)
 * Local-first browser forensics workbench
 *
 * Copyright (c) 2026 DyNooob. All rights reserved.
 * Author: DyNooob
 * Website: https://www.forensicspp.com
 * Platform: DigiForensics.cn
 * Project: https://github.com/DyNooob/ForensicsPP
 *
 * Forensics++ is an open-source, browser-side toolkit for CTF/MISC,
 * lightweight forensic triage, encoding/decoding, metadata inspection,
 * hashes, archive parsing, and local analysis.
 *
 * Do not use this project for unauthorized access, intrusion,
 * privacy infringement, or unlawful activity.
 *
 * Released under the MIT License.
 * Full source code: https://github.com/DyNooob/ForensicsPP
 */

import { copyText } from "../utils/clipboard";
import React from "react";
import { statusPresentation } from "../core/analysisPresentation";
import { localizeRowLabel } from "../i18nRowLabels";
import { useUiLang } from "../uiLang";
import { Button, Checkbox, Input, InputNumber, Progress, Select } from "antd";
import { CopyOutlined } from "@ant-design/icons";
import type { ButtonProps, CheckboxProps, InputNumberProps, InputProps, InputRef, SelectProps } from "antd";

export type AButtonProps = Omit<ButtonProps, "type" | "variant"> & {
  variant?: "filled" | "outlined" | "text" | string;
};

export function AButton({ variant, className, ...props }: AButtonProps) {
  const type: ButtonProps["type"] = variant === "filled" ? "primary" : variant === "text" ? "text" : "default";
  return (
    <Button
      {...props}
      className={["app-button", variant ? `app-button--${variant}` : "", className].filter(Boolean).join(" ")}
      type={type}
    />
  );
}

export function ALinearProgress({ percent, label }: { percent?: number; label?: string } = {}) {
  return <Progress className="app-linear-progress" percent={percent ?? 100} showInfo={false}
    status={percent === undefined ? "active" : "normal"} aria-label={label} />;
}

type SegmentedContextValue = {
  value?: string;
};

const SegmentedContext = React.createContext<SegmentedContextValue>({});

export function ASegmentedGroup({
  className,
  value,
  children,
  ...props
}: React.HTMLAttributes<HTMLDivElement> & { value?: string; selects?: string }) {
  const { selects: _selects, role, ...rest } = props;
  return (
    <SegmentedContext.Provider value={{ value }}>
      <div
        {...rest}
        className={["app-segmented", className].filter(Boolean).join(" ")}
        role={role ?? "group"}
      >
        {children}
      </div>
    </SegmentedContext.Provider>
  );
}

export function ASegmentedButton({
  value,
  className,
  children,
  ...props
}: AButtonProps & { value?: string }) {
  const group = React.useContext(SegmentedContext);
  const active = Boolean(value && group.value === value);
  return (
    <AButton
      {...props}
      aria-pressed={active}
      data-selected={active ? "true" : "false"}
      className={["app-segmented-button", active ? "active" : "", className].filter(Boolean).join(" ")}
      variant={active ? "filled" : "outlined"}
    >
      {children}
    </AButton>
  );
}

export function ATextField({
  clearable,
  label: _label,
  variant: _variant,
  onInput,
  ...props
}: InputProps & { clearable?: boolean; label?: string; variant?: string; ref?: React.Ref<InputRef> }) {
  return <Input {...props} allowClear={clearable ?? props.allowClear} onInput={onInput} />;
}

export function APasswordField(props: InputProps) {
  return <Input.Password {...props} data-report-private />;
}

export function ACheckbox({ className, ...props }: CheckboxProps) {
  return <Checkbox {...props} className={["app-checkbox", className].filter(Boolean).join(" ")} />;
}

export function AInputNumber({ className, ...props }: InputNumberProps<number>) {
  return <InputNumber<number> {...props} className={["app-input-number", className].filter(Boolean).join(" ")} />;
}

export function ASelect({ className, ...props }: SelectProps) {
  return (
    <Select
      {...props}
      className={["app-select", className].filter(Boolean).join(" ")}
      popupMatchSelectWidth={props.popupMatchSelectWidth ?? false}
    />
  );
}

export function AList({ className, children }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={["app-list", className].filter(Boolean).join(" ")}>{children}</div>;
}

export function AListSubheader({ children }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className="app-list-subheader">{children}</div>;
}

export function AListItem({
  className,
  active,
  children,
  onClick,
  href,
  title,
  "aria-current": ariaCurrent,
  "data-tool-nav-id": toolId
}: React.AnchorHTMLAttributes<HTMLAnchorElement> & {
  active?: boolean;
  href: string;
  "data-tool-nav-id"?: string;
}) {
  return (
    <a
      className={["app-list-item", active ? "active" : "", className].filter(Boolean).join(" ")}
      href={href}
      title={title}
      aria-current={ariaCurrent}
      data-tool-nav-id={toolId}
      onClick={onClick}
    >
      <span>{children}</span>
    </a>
  );
}

export function ACard({
  className,
  children
}: React.HTMLAttributes<HTMLDivElement> & { variant?: string }) {
  return <div className={["app-card", className].filter(Boolean).join(" ")}>{children}</div>;
}

export function AChip({
  className,
  selected,
  selectable,
  children,
  onClick,
  style,
  title
}: {
  className?: string;
  selected?: boolean;
  selectable?: boolean;
  variant?: string;
  children?: React.ReactNode;
  onClick?: React.MouseEventHandler<HTMLElement>;
  style?: React.CSSProperties;
  title?: string;
}) {
  const classes = ["app-chip", selected ? "selected" : "", onClick || selectable ? "app-chip-button" : "", className].filter(Boolean).join(" ");
  if (onClick || selectable) {
    return (
      <button
        className={classes}
        type="button"
        aria-pressed={selected}
        onClick={onClick as React.MouseEventHandler<HTMLButtonElement> | undefined}
        style={style}
        title={title}
      >
        {children}
      </button>
    );
  }
  return <span className={classes} style={style} title={title}>{children}</span>;
}

export function PanelTitle({ title }: { title: string }) {
  return <h2 className="panel-title">{title}</h2>;
}

export function ToolPanelHeader({
  title,
  subtitle,
  actions,
  className
}: {
  title: string;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={["panel-heading-row", "tool-panel-header", className].filter(Boolean).join(" ")}>
      <div className="tool-panel-header-copy">
        <PanelTitle title={title} />
        {subtitle && <span>{subtitle}</span>}
      </div>
      {actions && <div className="button-row compact-buttons tool-panel-header-actions">{actions}</div>}
    </div>
  );
}

export function ToolFactGrid({
  items,
  className,
  copyLabel = "Copy"
}: {
  items: Array<{ label: string; value: React.ReactNode; copyValue?: string; detail?: React.ReactNode; disabled?: boolean }>;
  className?: string;
  copyLabel?: string;
}) {
  return (
    <div className={["tool-fact-grid", className].filter(Boolean).join(" ")}>
      {items.map((item) => {
        const copyable = !item.disabled && Boolean(item.copyValue && item.copyValue !== "--");
        const content = <>
          <span>{item.label}</span>
          <strong>{item.value}</strong>
          {item.detail && <em>{item.detail}</em>}
        </>;
        return copyable ? (
          <button
            className="result-copy-card"
            type="button"
            key={item.label}
            aria-label={`${copyLabel} ${item.label}`}
            title={`${copyLabel} ${item.label}`}
            onClick={() => void copyText(item.copyValue!)}
          >
            {content}
            <CopyOutlined className="result-copy-icon" aria-hidden="true" />
          </button>
        ) : (
          <div className="result-copy-card result-fact-card" key={item.label}>{content}</div>
        );
      })}
    </div>
  );
}

export function ToolStageFeatures({
  items
}: {
  items: Array<{ label: string; value: string; detail: string }>;
}) {
  return (
    <div className="tool-stage-meta">
      {items.map((item) => (
        <article className="tool-stage-card" key={`${item.label}-${item.value}`}>
          <span>{item.label}</span>
          <strong>{item.value}</strong>
          <em>{item.detail}</em>
        </article>
      ))}
    </div>
  );
}

export function ToolWorkspaceFrame({ children }: { children: React.ReactNode }) {
  return <div className="tool-page-shell">{children}</div>;
}

export function InfoTable({ rows }: { rows: Array<[string, string]> }) {
  const lang = useUiLang();
  return (
    <table className="info-table">
      <tbody>
        {rows.map(([label, value], index) => {
          const presentation = statusPresentation(label, value, lang === "en");
          return <tr key={`${label}-${index}`} data-severity={presentation.level}>
            <th scope="row">{localizeRowLabel(label, lang)}</th>
            <td>{presentation.value}</td>
          </tr>;
        })}
      </tbody>
    </table>
  );
}

export function ResponsiveDataTable({ headings, rows, className, label, pagination, scrollClassName, scrollRef }: {
  headings: string[];
  rows: Array<{
    key: React.Key;
    cells: React.ReactNode[];
    selected?: boolean;
    severity?: "info" | "warn" | "danger";
    onClick?: React.MouseEventHandler<HTMLTableRowElement>;
  }>;
  className?: string;
  label?: string;
  pagination?: { first: number; total: number };
  scrollClassName?: string;
  scrollRef?: React.Ref<HTMLDivElement>;
}) {
  return (
    <div className={["table-scroll", "compact-scroll", scrollClassName].filter(Boolean).join(" ")} ref={scrollRef}>
      <table className={["data-table", "responsive-data-table", className].filter(Boolean).join(" ")} role="table"
        aria-label={label} aria-rowcount={pagination && pagination.total + 1}>
        <thead role="rowgroup"><tr role="row" aria-rowindex={pagination && 1}>{headings.map((heading) => <th key={heading} scope="col" role="columnheader">{heading}</th>)}</tr></thead>
        <tbody role="rowgroup">
          {rows.map(({ key, cells, selected, severity, onClick }, rowIndex) => (
            <tr key={key} role="row" aria-rowindex={pagination && pagination.first + rowIndex + 2}
              className={selected ? "selected-row" : undefined} data-severity={severity} onClick={onClick}>
              {cells.map((cell, index) => (
                <td key={headings[index]} role="cell">
                  <span className="responsive-data-label" aria-hidden="true">{headings[index]}</span>
                  <div>{cell}</div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
