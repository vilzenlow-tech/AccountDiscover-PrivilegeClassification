export function SideDrawer({ title, subtitle, onClose, children }: { title: string; subtitle: string; onClose: () => void; children: React.ReactNode }) {
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/30 backdrop-blur-[1px]">
      <aside className="flex h-full w-full max-w-xl flex-col border-l border-slate-200 bg-white shadow-2xl">
        <div className="border-b border-slate-200 px-5 py-4">
          <div className="flex items-start justify-between gap-4">
            <div>
              <div className="text-[13px] text-slate-500">{title}</div>
              <h2 className="mt-1 text-lg font-medium text-slate-950">{subtitle}</h2>
            </div>
            <button className="rounded-md px-2 py-1 text-sm font-medium text-slate-500 hover:bg-slate-100 hover:text-slate-900" onClick={onClose}>Close</button>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </aside>
    </div>
  )
}

export function DrawerActions({ children }: { children: React.ReactNode }) {
  return <div className="sticky bottom-0 mt-4 flex gap-2 border-t border-slate-200 bg-white/95 py-4 backdrop-blur">{children}</div>
}
