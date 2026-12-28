import type { ReactNode } from 'react';

/** A part of a page. On large screens it stands beside others and has a frame. */
export function Card({ children }: { children: ReactNode }) {
  return <div className="card">{children}</div>;
}

/** Two columns on large screens, one below the other elsewhere. */
export function Columns({ children }: { children: [ReactNode, ReactNode] }) {
  return (
    <div className="columns">
      <div>{children[0]}</div>
      <div>{children[1]}</div>
    </div>
  );
}

/** What is worked with, and beside it a form that adds something. */
export function WithForm({ children, form }: { children: ReactNode; form: ReactNode }) {
  return (
    <div className="with-form">
      <div>{children}</div>
      {form && <div className="card side">{form}</div>}
    </div>
  );
}
