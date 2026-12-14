import React from 'react'
// Plain shield mark.
export default function Logo({ size = 32 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" className="logo" aria-label="LENz logo">
      <path d="M16 2.5 L27 6 V15 C27 21.5 22.6 26.6 16 29.5 C9.4 26.6 5 21.5 5 15 V6Z" fill="#0E7A3A" />
      <path d="M10.5 15.8 L14.4 19.6 L21.8 11.6" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
