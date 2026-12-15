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
