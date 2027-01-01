import type { Block, Card } from "@/content/contract";
import { Icon, type IconName } from "./report/Icons";
import { RichText } from "./RichText";
import { linkIcon } from "./siteMenu";

/**
 * Renders contract blocks as React elements. Nothing here uses
 * dangerouslySetInnerHTML: content is data, never markup.
 * Block set mirrors the former Vite frontend/src/components/article/ArticleBlocks.jsx (since removed).
 */
const CALLOUT_LABEL = { note: "Note", warning: "Caution", key: "Key finding" } as const;

function CardBody({ card, icon }: { card: Card; icon?: IconName }) {
  return (
    <>
      <span className="a-card-main">
        {icon && <span className="a-card-icon" aria-hidden="true"><Icon name={icon} size={22} /></span>}
        <span className="a-card-head">
          <strong className="a-card-title">{card.title}</strong>
          {card.tag && <span className="a-card-tag">{card.tag}</span>}
        </span>
        <span className="a-card-text">{card.text}</span>
        {card.chips && (
          <span className="a-card-chips">
            {card.chips.map((c) => (
              <span key={c}>{c}</span>
            ))}
          </span>
        )}
      </span>
      {card.points && (
        <div className="a-card-goals">
          <span className="a-card-label">Goals</span>
          <ul className="a-card-points">
            {card.points.map((p, i) => (
              <li key={i}>{p}</li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
}

function CardView({ card, icon }: { card: Card; icon?: IconName }) {
  if (!card.href) {
    return (
      <div className="a-card">
        <CardBody card={card} icon={icon} />
      </div>
    );
  }
  const external = /^https?:/.test(card.href);
  return (
    <a
      className="a-card a-card-link"
      href={card.href}
      {...(external ? { target: "_blank", rel: "noopener noreferrer" } : {})}
    >
      <CardBody card={card} icon={icon} />
      <span className="a-card-arrow" aria-hidden="true">{external ? "↗" : "→"}</span>
      {external && <span className="visually-hidden"> (opens in a new tab)</span>}
    </a>
  );
}

/** Each card's icon, only when every card has one of its own: a repeated icon says nothing. */
function cardIcons(cards: Card[]): (IconName | undefined)[] {
  const icons = cards.map((c) => (c.href ? linkIcon(c.href) : undefined));
  return icons.every(Boolean) && new Set(icons).size === icons.length ? icons : cards.map(() => undefined);
}

function BlockView({ block }: { block: Block }) {
  switch (block.type) {
    case "p":
      return <p className="a-p">{block.text}</p>;
    case "rich":
      return <RichText blocks={block.content} />;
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
    case "cards": {
      const icons = cardIcons(block.items);
      return (
        <ul className="a-cards">
          {block.items.map((card, i) => (
            <li key={i}>
              <CardView card={card} icon={icons[i]} />
            </li>
          ))}
        </ul>
      );
    }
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
