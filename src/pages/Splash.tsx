import { motion } from "framer-motion";

export function Splash({ error }: { error?: string | null }) {
  return (
    <div className="relative flex h-full flex-col items-center justify-center bg-bg">
      <div className="bg-grid absolute inset-0 opacity-[0.35] [mask-image:radial-gradient(ellipse_at_center,black_20%,transparent_70%)]" />
      <motion.img src="/logo.svg" alt="" className="relative size-20" initial={{ scale: 0.9, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ duration: 0.4 }} />
      <motion.div className="relative mt-5 text-center" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.15 }}>
        <div className="text-xl font-semibold tracking-tight">TraceVault</div>
        <div className="mt-1 text-[13px] text-muted">Investigate. Correlate. Preserve.</div>
      </motion.div>
      {error ? (
        <div className="relative mt-6 max-w-md rounded-md border border-danger/30 bg-danger/10 px-4 py-3 text-center text-[13px] text-danger">{error}</div>
      ) : (
        <motion.div className="relative mt-8 h-0.5 w-40 overflow-hidden rounded bg-line">
          <motion.div className="h-full w-1/3 bg-gradient-to-r from-accent to-cyan" animate={{ x: ["-100%", "300%"] }} transition={{ repeat: Infinity, duration: 1.1, ease: "easeInOut" }} />
        </motion.div>
      )}
    </div>
  );
}
