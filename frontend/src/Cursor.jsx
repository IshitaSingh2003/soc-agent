import React, { useEffect, useRef, useState } from 'react'
// Small shield pointer (18px). Replaces the system cursor on fine pointers only; keyboard and touch are untouched.
export default function Cursor() {
  const el = useRef(), [on, setOn] = useState(false), [hot, setHot] = useState(false)
  useEffect(() => {
    if (!window.matchMedia('(pointer:fine)').matches) return
    setOn(true); document.body.classList.add('nocursor')
    const mv = e => { if (el.current) el.current.style.transform = `translate(${e.clientX}px,${e.clientY}px)` }
    const over = e => setHot(!!e.target.closest('button,a,textarea,[data-cursor]'))
    window.addEventListener('pointermove', mv); window.addEventListener('pointerover', over)
    return () => { window.removeEventListener('pointermove', mv); window.removeEventListener('pointerover', over); document.body.classList.remove('nocursor') }
  }, [])
  if (!on) return null
  return (
    <div ref={el} className={'cur-shield' + (hot ? ' hot' : '')} aria-hidden="true">
      <svg width="18" height="21" viewBox="0 0 18 21"><path d="M9 1 L16.5 3.6 V10 C16.5 14.6 13.4 18 9 20 C4.6 18 1.5 14.6 1.5 10 V3.6Z" /><path className="chk" d="M5.6 10.4 L8 12.8 L12.4 7.8" /></svg>
    </div>
  )
}
