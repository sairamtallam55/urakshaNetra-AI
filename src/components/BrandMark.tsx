export function BrandMark({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M18 3L5.5 7.8V17.4C5.5 25.1 10.8 31.3 18 33C25.2 31.3 30.5 25.1 30.5 17.4V7.8L18 3Z"
        className="fill-[#102A35] dark:fill-[#132630] stroke-[#16CFC2]"
        strokeWidth="1.75"
      />
      <path
        d="M10.5 18C12.3 14.8 14.9 13.2 18 13.2C21.1 13.2 23.7 14.8 25.5 18C23.7 21.2 21.1 22.8 18 22.8C14.9 22.8 12.3 21.2 10.5 18Z"
        stroke="#EAF6F7"
        strokeWidth="1.7"
        strokeLinejoin="round"
      />
      <circle cx="18" cy="18" r="2.8" fill="#16CFC2" />
    </svg>
  );
}
