import type { RichBlock, RichInline } from "@/content/rich-text";

/**
 * Formatted text as React elements. The nodes were validated by the content
 * contract; nothing here renders markup from a string.
 */
function Inline({ node }: { node: RichInline }) {
  if (typeof node === "string") return node;
  switch (node.tag) {
    case "br":
      return <br />;
    case "a": {
      const external = /^https?:/.test(node.href);
      return (
        <a href={node.href} {...(external ? { rel: "noopener noreferrer" } : {})}>
          <Inlines nodes={node.children} />
        </a>
      );
    }
    default: {
      const Tag = node.tag;
      return (
        <Tag>
          <Inlines nodes={node.children} />
        </Tag>
      );
    }
  }
}

function Inlines({ nodes }: { nodes: RichInline[] }) {
  return nodes.map((n, i) => <Inline key={i} node={n} />);
}

type Lead = { name: string; mark: string; gap: string; rest: RichInline[] };

/** A point that opens with a bold name, split from the mark after it: "Name: text", "Name. Text" or "Name — text". */
function leadOf([first, second, ...others]: (RichInline | undefined)[]): Lead | null {
  if (typeof first !== "object" || first.tag !== "strong" || first.children.length !== 1 || typeof second !== "string") return null;
  const text = first.children[0];
  if (typeof text !== "string") return null;
  const [, name = "", mark = ""] = text.match(/^(.*?)([:.]?)$/s)!;
  const [, gap = "", rest = ""] = second.match(/^(\s*(?:[—–]\s*)?)(.*)$/s)!;
  return rest ? { name, mark, gap, rest: [rest, ...others.filter((n) => n !== undefined)] } : null;
}

/** A list of at least three such points; pages can show it as tiles (PageLayout.module.css). */
function leadsOf(items: { children: RichInline[] }[]): Lead[] | null {
  const leads = items.map((li) => leadOf(li.children));
  return leads.length >= 3 && leads.every((l) => l !== null) ? leads : null;
}

export function RichText({ blocks }: { blocks: RichBlock[] }) {
  return blocks.map((b, i) => {
    if (b.tag === "p") {
      return (
        <p key={i} className="a-p">
          <Inlines nodes={b.children} />
        </p>
      );
    }
    const Tag = b.tag;
    const leads = leadsOf(b.children);
    if (leads) {
      return (
        <Tag key={i} className="a-list a-leads">
          {leads.map((l, j) => (
            <li key={j}>
              <strong>{l.name}{l.mark && <span className="a-sep">{l.mark}</span>}</strong>
              <span className="a-sep">{l.gap}</span>
              <span className="a-rest"><Inlines nodes={l.rest} /></span>
            </li>
          ))}
        </Tag>
      );
    }
    return (
      <Tag key={i} className="a-list">
        {b.children.map((li, j) => (
          <li key={j}>
            <Inlines nodes={li.children} />
          </li>
        ))}
      </Tag>
    );
  });
}
