import { useDisclosure } from "@mantine/hooks";
import { Popover, Text, UnstyledButton } from "@mantine/core";

/**
 * Explanatory help on hover *or* tap.
 *
 * A Tooltip opens only on hover, so on a phone the explanation it carries is unreachable. This
 * opens on hover for a pointer and toggles on tap/click/Enter, and is a real button so the
 * keyboard can get to it.
 */
export function Hint({
  label,
  children,
  width = 320,
}: {
  label: React.ReactNode;
  children: React.ReactNode;
  width?: number;
}) {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  return (
    <Popover opened={opened} onChange={(o) => (o ? open() : close())} width={width} withArrow shadow="md">
      <Popover.Target>
        <UnstyledButton
          onClick={toggle}
          onMouseEnter={open}
          onMouseLeave={close}
          onBlur={close}
          style={{ cursor: "help" }}
        >
          {children}
        </UnstyledButton>
      </Popover.Target>
      <Popover.Dropdown style={{ pointerEvents: "none" }}>
        <Text size="xs">{label}</Text>
      </Popover.Dropdown>
    </Popover>
  );
}
