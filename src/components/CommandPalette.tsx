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

import React from "react";
import { CloseOutlined } from "@ant-design/icons";
import { AButton } from "./ui";
import type { Translation } from "../i18n";
import type { AppCommand } from "../models";

export function CommandPalette({
  t,
  query,
  commands,
  onQueryChange,
  onClose,
  shouldIgnoreBackdropClose,
  onRun
}: {
  t: Translation;
  query: string;
  commands: AppCommand[];
  onQueryChange: (value: string) => void;
  onClose: () => void;
  shouldIgnoreBackdropClose?: () => boolean;
  onRun: (command: AppCommand) => void;
}) {
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const resultRef = React.useRef<HTMLDivElement | null>(null);
  const listId = React.useId();
  const [selectedIndex, setSelectedIndex] = React.useState(0);
  const selectedCommand = commands[Math.min(selectedIndex, Math.max(commands.length - 1, 0))];

  React.useLayoutEffect(() => {
    inputRef.current?.focus({ preventScroll: true });
  }, []);

  React.useLayoutEffect(() => {
    const results = resultRef.current;
    if (!results) return;
    if (selectedIndex === 0) results.scrollTop = 0;
    else results.querySelector(".command-item.active")?.scrollIntoView({ block: "nearest" });
  }, [query, selectedCommand?.id, selectedIndex]);

  const renderOption = (command: AppCommand) => (
    <button
      className={command.id === selectedCommand?.id ? "command-item active" : "command-item"}
      id={`${listId}-${command.id}`}
      key={command.id}
      type="button"
      role="option"
      tabIndex={-1}
      aria-selected={command.id === selectedCommand?.id}
      onMouseDown={(event) => event.preventDefault()}
      onClick={() => onRun(command)}
    >
      <span className="command-item-main">
        <strong>{command.label}</strong>
        <span>{command.hint}</span>
      </span>
    </button>
  );

  return (
    <div
      className="modal-backdrop command-backdrop"
      role="presentation"
      onClick={(event) => {
        if (event.target !== event.currentTarget || shouldIgnoreBackdropClose?.()) return;
        onClose();
      }}
    >
      <div
        className="modal-panel command-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="command-title"
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
          if (event.key === "Escape") {
            event.preventDefault();
            onClose();
          }
          if (event.key === "Tab") {
            const close = event.currentTarget.querySelector<HTMLButtonElement>(".modal-close-button");
            const next = event.target === close ? inputRef.current : close;
            event.preventDefault();
            next?.focus();
          }
        }}
      >
        <div className="command-title-row">
          <h2 id="command-title">{t.commandPalette}</h2>
          <AButton className="modal-close-button" variant="text" icon={<CloseOutlined aria-hidden="true" />} aria-label={t.close} title={t.close} onClick={onClose} />
        </div>
        <input
          ref={inputRef}
          className="command-search"
          value={query}
          role="combobox"
          aria-autocomplete="list"
          aria-expanded={commands.length > 0}
          aria-controls={listId}
          aria-activedescendant={selectedCommand ? `${listId}-${selectedCommand.id}` : undefined}
          aria-label={t.commandPlaceholder}
          placeholder={t.commandPlaceholder}
          onChange={(event) => {
            setSelectedIndex(0);
            onQueryChange(event.target.value);
          }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
            if (event.key === "ArrowDown") {
              event.preventDefault();
              setSelectedIndex((value) => commands.length ? (Math.min(value, commands.length - 1) + 1) % commands.length : 0);
              return;
            }
            if (event.key === "ArrowUp") {
              event.preventDefault();
              setSelectedIndex((value) => commands.length ? (Math.min(value, commands.length - 1) - 1 + commands.length) % commands.length : 0);
              return;
            }
            if (event.key === "Enter" && selectedCommand) {
              event.preventDefault();
              onRun(selectedCommand);
              return;
            }
          }}
        />
        <div className="command-results" id={listId} role="listbox" aria-label={t.commandPlaceholder} ref={resultRef} hidden={!commands.length}>
          {query.trim() ? commands.map(renderOption) : [t.commandGroupTools, t.commandGroupActions].map((group) => (
            <section key={group} role="group" aria-label={group}>
              <h3 aria-hidden="true">{group}</h3>
              {commands.filter((command) => command.group === group).map(renderOption)}
            </section>
          ))}
        </div>
        {!commands.length && <div className="command-empty" role="status">{t.commandNoResults}</div>}
      </div>
    </div>
  );
}
