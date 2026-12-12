import React, { useMemo, useRef } from 'react'
import * as THREE from 'three'
import { Canvas, useFrame } from '@react-three/fiber'
import { Float, Environment, Lightformer, Sparkles } from '@react-three/drei'

// Heater-shield outline (symmetric), used for the outer plate and the inner inlay.
function shieldShape(s = 1) {
  const sh = new THREE.Shape()
  sh.moveTo(0, 1.3 * s)
  sh.bezierCurveTo(0.35 * s, 1.05 * s, 0.75 * s, 0.95 * s, 1.05 * s, 0.95 * s)
  sh.lineTo(1.05 * s, 0.15 * s)
  sh.bezierCurveTo(1.05 * s, -0.6 * s, 0.55 * s, -1.0 * s, 0, -1.5 * s)
  sh.bezierCurveTo(-0.55 * s, -1.0 * s, -1.05 * s, -0.6 * s, -1.05 * s, 0.15 * s)
  sh.lineTo(-1.05 * s, 0.95 * s)
  sh.bezierCurveTo(-0.75 * s, 0.95 * s, -0.35 * s, 1.05 * s, 0, 1.3 * s)
  return sh
}
const halo = (() => {
  if (typeof document === 'undefined') return null
  const c = document.createElement('canvas'); c.width = c.height = 256
  const g = c.getContext('2d'), r = g.createRadialGradient(128, 128, 10, 128, 128, 128)
  r.addColorStop(0, 'rgba(198,243,107,.95)'); r.addColorStop(.45, 'rgba(120,225,190,.35)'); r.addColorStop(1, 'rgba(120,225,190,0)')
  g.fillStyle = r; g.fillRect(0, 0, 256, 256); return new THREE.CanvasTexture(c)
})()

function FingerprintInlay() {
  // concentric open arcs, like the fingerprint on Pip's brooch
  const radii = [0.16, 0.3, 0.44, 0.58, 0.72]
  return (
    <group position={[0, 0.05, 0.5]}>
      {radii.map((r, i) => (
        <mesh key={i} rotation={[0, 0, Math.PI * 0.5 + (i % 2 ? 0.25 : -0.25) + 0.35]}>
          <torusGeometry args={[r, 0.028, 12, 64, Math.PI * (1.45 + (i % 3) * 0.1)]} />
          <meshStandardMaterial color="#0E7A3A" emissive="#19E08A" emissiveIntensity={0.9} roughness={0.3} />
        </mesh>
      ))}
      <mesh position={[0, -0.34, 0]}><capsuleGeometry args={[0.028, 0.5, 6, 12]} /><meshStandardMaterial color="#0E7A3A" emissive="#19E08A" emissiveIntensity={0.9} /></mesh>
    </group>
  )
}

function Shield() {
  const g = useRef(), r1 = useRef(), r2 = useRef(), r3 = useRef(), sweep = useRef()
  const outer = useMemo(() => new THREE.ExtrudeGeometry(shieldShape(1), { depth: 0.3, bevelEnabled: true, bevelThickness: 0.14, bevelSize: 0.12, bevelSegments: 12, curveSegments: 48 }), [])
  const inner = useMemo(() => new THREE.ExtrudeGeometry(shieldShape(0.8), { depth: 0.12, bevelEnabled: true, bevelThickness: 0.06, bevelSize: 0.05, bevelSegments: 8, curveSegments: 48 }), [])
  useFrame(({ pointer, clock }) => {
    const t = clock.elapsedTime, sy = window.scrollY
    g.current.rotation.y += (pointer.x * 0.55 - g.current.rotation.y) * 0.05
    g.current.rotation.x += (-pointer.y * 0.3 - g.current.rotation.x) * 0.05
    g.current.scale.setScalar(Math.max(0.6, 1 - sy / 1800))
    r1.current.rotation.z = t * 0.25; r2.current.rotation.z = -t * 0.18; r3.current.rotation.z = t * 0.1
    sweep.current.position.y = Math.sin(t * 0.9) * 1.35
    sweep.current.material.opacity = 0.18 + 0.12 * Math.cos(t * 0.9) ** 2
  })
  return (
    <group ref={g}>
      <sprite scale={[8.5, 8.5, 1]} position={[0, 0, -0.9]}><spriteMaterial map={halo} transparent depthWrite={false} /></sprite>
      <Float speed={1.4} rotationIntensity={0.25} floatIntensity={0.9}>
        <group position={[0, -0.05, 0]}>
          <mesh geometry={outer} position={[0, 0, -0.15]}>
            <meshPhysicalMaterial color="#8FE86A" roughness={0.12} metalness={0.25} clearcoat={1} clearcoatRoughness={0.05} iridescence={1} iridescenceIOR={1.5} envMapIntensity={1.3} />
          </mesh>
          <mesh geometry={inner} position={[0, 0, 0.28]}>
            <meshPhysicalMaterial color="#E4FFD2" roughness={0.18} metalness={0.1} clearcoat={1} envMapIntensity={1.1} />
          </mesh>
          <FingerprintInlay />
          {/* scan beam that sweeps the shield face */}
          <mesh ref={sweep} position={[0, 0, 0.58]}><planeGeometry args={[1.5, 0.06]} /><meshBasicMaterial color="#19B36A" transparent opacity={0.25} depthWrite={false} /></mesh>
        </group>
      </Float>
      {/* orbiting radar rings */}
      <mesh ref={r1} rotation={[1.15, 0.2, 0]}><torusGeometry args={[2.3, 0.012, 8, 160]} /><meshBasicMaterial color="#2FBF55" transparent opacity={0.7} /></mesh>
      <mesh ref={r2} rotation={[1.35, -0.5, 0.4]}><torusGeometry args={[2.7, 0.01, 8, 160]} /><meshBasicMaterial color="#27B7D6" transparent opacity={0.55} /></mesh>
      <mesh ref={r3} rotation={[0.2, 0.9, 0]}><torusGeometry args={[3.05, 0.008, 8, 160, Math.PI * 1.5]} /><meshBasicMaterial color="#0E7A3A" transparent opacity={0.5} /></mesh>
      <Sparkles count={50} scale={[11, 6, 3]} size={4} speed={0.45} color="#2fbf6b" />
    </group>
  )
}

export default function Orb() {
  return (
    <Canvas dpr={[1, 1.6]} camera={{ position: [0, 0, 5.3], fov: 40 }} gl={{ alpha: true, antialias: true }}>
      <ambientLight intensity={0.6} />
      <Shield />
      <Environment resolution={256}>
        <Lightformer form="rect" intensity={5} color="#FFFFFF" position={[4, 3, 3]} scale={[8, 3, 1]} />
        <Lightformer form="rect" intensity={4} color="#E6FFB0" position={[-5, -2, 2]} scale={[6, 3, 1]} />
        <Lightformer form="ring" intensity={3} color="#7FE3C6" position={[0, 4, -3]} scale={5} />
        <Lightformer form="rect" intensity={2.5} color="#BFF5FF" position={[0, 0, 6]} scale={[10, 2, 1]} />
      </Environment>
    </Canvas>
  )
}
