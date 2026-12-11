import type { Block } from "@/content/contract";

/**
 * Renders contract blocks as plain React text nodes. Nothing here uses
 * dangerouslySetInnerHTML: content is data, never markup.
 * Block set mirrors frontend/src/components/article/ArticleBlocks.jsx.
 */
const CALLOUT_LABEL = { note: "Note", warning: "Caution", key: "Key finding" } as const;

function BlockView({ block }: { block: Block }) {
  switch (block.type) {
    case "p":
      return <p className="a-p">{block.text}</p>;
    case "h3":
      return <h3 className="a-h3">{block.text}</h3>;
    case "list": {
      const Tag = block.ordered ? "ol" : "ul";
      return (
        <Tag className="a-list">
          {block.items.map((item, i) => (
            <li key={i}>{item}</li>
          ))}
        </Tag>
      );
    }
    case "table":
      return (
        <figure className="a-table">
          <div className="a-table-scroll" tabIndex={0} role="group" aria-label={block.caption ?? "Data table"}>
            <table>
              <thead>
                <tr>
                  {block.columns.map((c, i) => (
                    <th key={i} scope="col">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {block.rows.map((row, r) => (
                  <tr key={r}>
                    {row.map((cell, c) =>
                      c === 0 ? (
                        <th key={c} scope="row">
                          {cell}
                        </th>
                      ) : (
                        <td key={c}>{cell}</td>
                      ),
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {block.caption && <figcaption>{block.caption}</figcaption>}
        </figure>
      );
    case "code":
      return (
        <figure className="a-code">
          <div className="a-code-lang">{block.language ?? "text"}</div>
          <pre tabIndex={0}>
            <code>{block.code}</code>
          </pre>
          {block.caption && <figcaption>{block.caption}</figcaption>}
        </figure>
      );
    case "callout":
      return (
        <aside className={`a-callout a-callout-${block.variant}`}>
          <span className="a-callout-tag">{CALLOUT_LABEL[block.variant]}</span>
          <div>
            {block.title && <strong>{block.title}</strong>}
            {block.text && <p>{block.text}</p>}
          </div>
        </aside>
      );
    case "stat":
      return (
        <dl className="a-stats">
          {block.items.map((it, i) => (
            <div key={i}>
              <dt>{it.value}</dt>
              <dd>{it.label}</dd>
            </div>
          ))}
        </dl>
      );
    case "steps":
      return (
        <ol className="a-steps">
          {block.items.map((it, i) => (
            <li key={i}>
              {it.title && <strong>{it.title}</strong>}
              {it.text && <span>{it.text}</span>}
            </li>
          ))}
        </ol>
      );
  }
}

export function ArticleBlocks({ blocks }: { blocks: Block[] }) {
  return (
    <>
      {blocks.map((b, i) => (
        <BlockView key={i} block={b} />
      ))}
    </>
  );
}
