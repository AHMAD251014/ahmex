export function AhmexLogo({ size = 26 }: { size?: number }) {
  return (
    <span className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0">
      <svg
        width={size}
        height={size}
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        <path
          d="M16 2.5L28 7.8V16.2C28 23.1 22.8 28.4 16 30C9.2 28.4 4 23.1 4 16.2V7.8L16 2.5Z"
          stroke="#3B82F6"
          strokeWidth="2"
          fill="#0D1525"
        />
        <path
          d="M16 8.2L22.5 21.5H19.4L17.9 18.2H14.1L12.6 21.5H9.5L16 8.2ZM15 15.8H17L16 13.4L15 15.8Z"
          fill="#22D3EE"
        />
      </svg>
      <span className="font-display text-lg font-bold tracking-tight text-[#F8FAFC]">AHMEX</span>
    </span>
  );
}
