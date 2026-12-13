// Small inline stroke icons so we don't need an icon package yet.
type IconProps = { size?: number };

const base = (size: number) => ({
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
});

export const UsersIcon = ({ size = 18 }: IconProps) => (
    <svg {...base(size)}>
        <circle cx="9" cy="8" r="3.5" />
        <path d="M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5" />
        <circle cx="17" cy="9" r="2.5" />
        <path d="M16.5 14.5c2.6.2 4.4 2 5 5" />
    </svg>
);

export const DevicesIcon = ({ size = 18 }: IconProps) => (
    <svg {...base(size)}>
        <rect x="3" y="4" width="18" height="12" rx="2" />
        <path d="M8 20h8M12 16v4" />
    </svg>
);

export const ShieldIcon = ({ size = 18 }: IconProps) => (
    <svg {...base(size)} strokeWidth={2}>
        <path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z" />
    </svg>
);

export const SearchIcon = ({ size = 16 }: IconProps) => (
    <svg {...base(size)} strokeWidth={2}>
        <circle cx="11" cy="11" r="7" />
        <path d="M20 20l-3.5-3.5" />
    </svg>
);

export const DotsIcon = ({ size = 16 }: IconProps) => (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor">
        <circle cx="5" cy="12" r="1.8" />
        <circle cx="12" cy="12" r="1.8" />
        <circle cx="19" cy="12" r="1.8" />
    </svg>
);
