import s from "./ModeSwitch.module.css";

/**
 * The popup's own two buttons at the size of the page. A radio group, so it works
 * by keyboard and without JavaScript: the section around it shows the matching
 * picture with :has(). Give `value` and `onChange` to control it; without them
 * the first choice is the default.
 */
export function ModeSwitch<V extends string>({ name, legend, modes, value, onChange }: {
  name: string;
  legend: string;
  modes: readonly { value: V; name: string }[];
  value?: V | null;
  onChange?: (value: V) => void;
}) {
  return (
    <fieldset className={s.choices}>
      <legend className="visually-hidden">{legend}</legend>
      {modes.map((m, i) => (
        <label key={m.value}>
          <input
            type="radio" id={`${name}-${m.value}`} name={`${name}-view`} value={m.value}
            {...(onChange ? { checked: value === m.value, onChange: () => onChange(m.value) } : { defaultChecked: i === 0 })}
          />
          <span>{m.name}</span>
        </label>
      ))}
    </fieldset>
  );
}
