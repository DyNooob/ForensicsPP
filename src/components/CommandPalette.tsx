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

function revealSelectedResult(results: HTMLDivElement) {
  const selected = results.querySelector(".command-item.active");
  if (!selected) return;
  const bounds = results.getBoundingClientRect();
  const option = selected.getBoundingClientRect();
  if (option.top < bounds.top || option.height > results.clientHeight) {
    results.scrollTop += option.top - bounds.top;
  } else if (option.bottom > bounds.bottom) {
    results.scrollTop += Math.ceil(option.bottom - bounds.bottom);
  }
}

export function CommandPalette({
  t,
  query,
  commands,
  workspaceMode,
  blocked,
  onQueryChange,
  onClose,
  shouldIgnoreBackdropClose,
  onRun
}: {
  t: Translation;
  query: string;
  commands: AppCommand[];
  workspaceMode: boolean;
  blocked: boolean;
  onQueryChange: (value: string) => void;
  onClose: () => void;
  shouldIgnoreBackdropClose?: () => boolean;
  onRun: (command: AppCommand, keyboard: boolean) => void;
}) {
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const resultRef = React.useRef<HTMLDivElement | null>(null);
  const closeSelectionRef = React.useRef<HTMLButtonElement | null>(null);
  const stopTaskRef = React.useRef<HTMLButtonElement | null>(null);
  const focusedAction = React.useRef<"stop" | "close" | null>(null);
  const listId = React.useId();
  const [selection, setSelection] = React.useState<{ id: string; index: number } | null>(null);
  const matchingIndex = selection ? commands.findIndex(command => command.id === selection.id) : -1;
  const activeIndex = matchingIndex >= 0 ? matchingIndex : Math.min(selection?.index ?? 0, Math.max(commands.length - 1, 0));
  const selectedCommand = commands[activeIndex];
  const stopTask = workspaceMode ? selectedCommand?.stopTask : undefined;
  const canStopTask = Boolean(stopTask);
  const canCloseWorkspace = Boolean(selectedCommand?.close);
  const searchLabel = workspaceMode ? t.searchOpenWorkspaces : t.commandPlaceholder;

  React.useLayoutEffect(() => {
    inputRef.current?.focus({ preventScroll: true });
  }, [workspaceMode]);

  React.useLayoutEffect(() => {
    if (blocked) return;
    const action = focusedAction.current;
    if (action === "stop" && !canStopTask || action === "close" && !canCloseWorkspace) {
      const control = action === "stop" ? stopTaskRef.current : closeSelectionRef.current;
      focusedAction.current = null;
      if (document.activeElement === document.body || document.activeElement === control) inputRef.current?.focus({ preventScroll: true });
    }
  }, [blocked, canCloseWorkspace, canStopTask]);

  React.useLayoutEffect(() => {
    const id = selectedCommand?.id;
    setSelection(current => id
      ? current?.id === id && current.index === activeIndex ? current : { id, index: activeIndex }
      : null);
    const results = resultRef.current;
    if (!results) return;
    if (activeIndex === 0) results.scrollTop = 0;
    else revealSelectedResult(results);
  }, [query, selectedCommand?.id, activeIndex]);

  React.useLayoutEffect(() => {
    const results = resultRef.current;
    if (!results) return;
    let frame = 0;
    const keepSelectionVisible = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => revealSelectedResult(results));
    };
    const resize = new ResizeObserver(keepSelectionVisible);
    resize.observe(results);
    window.addEventListener("resize", keepSelectionVisible);
    return () => {
      resize.disconnect();
      window.removeEventListener("resize", keepSelectionVisible);
      cancelAnimationFrame(frame);
    };
  }, []);

  const selectIndex = (index: number) => {
    const command = commands[index];
    if (command) setSelection({ id: command.id, index });
  };

  const moveByPage = (direction: 1 | -1) => {
    const results = resultRef.current;
    if (!results || commands.length < 2) return;
    const options = results.querySelectorAll<HTMLElement>(".command-item");
    const current = options[activeIndex];
    if (!current) return;
    const targetTop = current.getBoundingClientRect().top + direction * results.clientHeight;
    const boundary = direction === 1 ? options.length - 1 : 0;
    let next = activeIndex;
    while (next !== boundary) {
      next += direction;
      const top = options[next].getBoundingClientRect().top;
      if ((top - targetTop) * direction >= 0) break;
    }
    selectIndex(next);
  };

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
      onClick={(event) => onRun(command, event.detail === 0)}
    >
      <span className="command-item-main">
        <strong>{command.label}</strong>
        {command.hint && <span>{command.hint}</span>}
      </span>
    </button>
  );

  return (
    <div
      className="modal-backdrop command-backdrop"
      role="presentation"
      inert={blocked}
      onClick={(event) => {
        if (event.target !== event.currentTarget || shouldIgnoreBackdropClose?.()) return;
        onClose();
      }}
    >
      <div
        className={`modal-panel command-panel${workspaceMode ? " workspace-picker" : ""}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby="command-title"
        onFocusCapture={() => {
          const active = document.activeElement;
          focusedAction.current = active === stopTaskRef.current ? "stop" : active === closeSelectionRef.current ? "close" : null;
        }}
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
          if (event.key === "Escape") {
            event.preventDefault();
            onClose();
          }
          if (event.key === "Tab") {
            const close = event.currentTarget.querySelector<HTMLButtonElement>(".modal-close-button");
            const controls = [inputRef.current, stopTaskRef.current, closeSelectionRef.current, close]
              .filter((control): control is HTMLInputElement | HTMLButtonElement => Boolean(control && !control.disabled));
            const position = controls.indexOf(document.activeElement as HTMLButtonElement | HTMLInputElement);
            const next = position === -1 ? (event.shiftKey ? controls.length - 1 : 0)
              : (position + (event.shiftKey ? -1 : 1) + controls.length) % controls.length;
            event.preventDefault();
            controls[next]?.focus();
          }
        }}
      >
        <div className="command-title-row">
          <h2 id="command-title">{workspaceMode ? t.openWorkspaces : t.commandPalette}</h2>
          <div className="command-title-actions">
            {stopTask && <button
              ref={stopTaskRef}
              type="button"
              className="command-stop-task"
              aria-label={stopTask.label}
              title={stopTask.label}
              onClick={() => {
                stopTask.run();
                inputRef.current?.focus({ preventScroll: true });
              }}
            >{stopTask.buttonLabel}</button>}
            {workspaceMode && <button
              ref={closeSelectionRef}
              type="button"
              className="command-close-workspace"
              disabled={!canCloseWorkspace}
              aria-label={selectedCommand?.close?.label ?? t.closeSelectedWorkspace}
              title={selectedCommand?.close?.label ?? t.closeSelectedWorkspace}
              onKeyDown={event => {
                if (event.repeat && (event.key === "Enter" || event.key === " ")) event.preventDefault();
              }}
              onClick={event => selectedCommand?.close?.run(event.currentTarget)}
            >{t.closeSelectedWorkspace}</button>}
            <AButton className="modal-close-button" variant="text" icon={<CloseOutlined aria-hidden="true" />} aria-label={t.close} title={t.close} onClick={onClose} />
          </div>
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
          aria-label={searchLabel}
          placeholder={workspaceMode ? t.toolSearchPlaceholder : t.commandSearchPlaceholder}
          onChange={(event) => {
            setSelection(null);
            onQueryChange(event.target.value);
          }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
            if (event.key === "PageDown" || event.key === "PageUp") {
              event.preventDefault();
              moveByPage(event.key === "PageDown" ? 1 : -1);
              return;
            }
            if (event.key === "ArrowDown") {
              event.preventDefault();
              if (commands.length) selectIndex((activeIndex + 1) % commands.length);
              return;
            }
            if (event.key === "ArrowUp") {
              event.preventDefault();
              if (commands.length) selectIndex((activeIndex - 1 + commands.length) % commands.length);
              return;
            }
            if (event.key === "Enter" && selectedCommand) {
              event.preventDefault();
              if (!event.repeat) onRun(selectedCommand, true);
              return;
            }
          }}
        />
        <div className="command-results" id={listId} role="listbox" aria-label={searchLabel} ref={resultRef} hidden={!commands.length}>
          {workspaceMode || query.trim() ? commands.map(renderOption) : [t.commandGroupTools, t.commandGroupActions].map((group) => (
            <section key={group} role="group" aria-label={group}>
              <h3 aria-hidden="true">{group}</h3>
              {commands.filter((command) => command.group === group).map(renderOption)}
            </section>
          ))}
        </div>
        {!commands.length && <div className="command-empty" role="status">{workspaceMode ? t.noMatchingWorkspaces : t.commandNoResults}</div>}
      </div>
    </div>
  );
}
