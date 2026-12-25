import { BarChart, LineChart } from 'echarts/charts'
import { DataZoomComponent, GridComponent, LegendComponent, MarkAreaComponent, MarkLineComponent, MarkPointComponent, ToolboxComponent, TooltipComponent } from 'echarts/components'
import * as echarts from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { useEffect, useRef, useState } from 'react'

echarts.use([LineChart, BarChart, GridComponent, TooltipComponent, LegendComponent, DataZoomComponent, MarkAreaComponent, MarkLineComponent, MarkPointComponent, ToolboxComponent, CanvasRenderer])

export const SERIES_VARS = ['--s1', '--s2', '--s3', '--s4', '--s5', '--s6', '--s7', '--s8']

export function cssVar(name: string) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
}

/** Re-render charts when the theme changes. */
export function useThemeKey() {
  const [k, setK] = useState(document.documentElement.dataset.theme ?? 'dark')
  useEffect(() => {
    const o = new MutationObserver(() => setK(document.documentElement.dataset.theme ?? 'dark'))
    o.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    return () => o.disconnect()
  }, [])
  return k
}

export interface Series {
  name: string
  data: [number, number | null][]
  color?: string // CSS var name or color
  type?: 'line' | 'bar'
  area?: boolean
  step?: boolean
  stack?: string
  dashed?: boolean
}

export interface Band {
  start: number
  end: number
  kind: 'outage' | 'gap' | 'info'
  label?: string
}

export interface Marker {
  ts: number
  kind: 'outage' | 'recovery' | 'spike' | 'latency'
  label: string
}

const resolve = (c: string | undefined, i: number) => {
  const v = c ?? SERIES_VARS[i % SERIES_VARS.length]
  return v.startsWith('--') ? cssVar(v) : v
}

export function TimeChart({ series, height = 260, yFormat = (v: number) => String(v), yMax, yMin, bands = [], markers = [], thresholds = [], zoom = true, start, end, onZoom, legend, bare = false }: {
  series: Series[]
  height?: number
  yFormat?: (v: number) => string
  yMax?: number
  yMin?: number
  bands?: Band[]
  markers?: Marker[]
  thresholds?: { value: number; label: string }[]
  zoom?: boolean
  start?: number
  end?: number
  onZoom?: (start: number, end: number) => void
  legend?: boolean
  bare?: boolean
}) {
  const ref = useRef<HTMLDivElement>(null)
  const chart = useRef<echarts.ECharts | null>(null)
  const theme = useThemeKey()
  const zoomCb = useRef(onZoom)
  zoomCb.current = onZoom

  useEffect(() => {
    if (!ref.current) return
    const c = echarts.init(ref.current, undefined, { renderer: 'canvas' })
    chart.current = c
    const ro = new ResizeObserver(() => c.resize())
    ro.observe(ref.current)
    c.on('datazoom', () => {
      const opt = c.getOption() as { dataZoom?: { startValue?: number; endValue?: number }[] }
      const dz = opt.dataZoom?.[0]
      if (dz?.startValue !== undefined && dz.endValue !== undefined) zoomCb.current?.(dz.startValue, dz.endValue)
    })
    return () => {
      ro.disconnect()
      c.dispose()
    }
  }, [])

  useEffect(() => {
    const c = chart.current
    if (!c) return
    const text = cssVar('--muted')
    const line = cssVar('--line')
    const panel = cssVar('--panel')
    const fg = cssVar('--text')
    const crit = cssVar('--crit')
    const ok = cssVar('--ok')
    const warn = cssVar('--warn')
    const showLegend = legend ?? series.length > 1
    const markArea = bands.length
      ? {
          silent: false,
          data: bands.map((b) => [
            {
              xAxis: b.start,
              name: b.label ?? (b.kind === 'outage' ? 'Outage' : b.kind === 'gap' ? 'Monitoring gap' : ''),
              itemStyle: { color: b.kind === 'outage' ? `${crit}33` : b.kind === 'gap' ? `${text}22` : `${warn}22` },
              label: { show: false },
            },
            { xAxis: b.end },
          ]),
        }
      : undefined
    const markPoint = markers.length
      ? {
          symbol: 'pin',
          symbolSize: 18,
          data: markers.map((m) => ({
            coord: [m.ts, 0],
            name: m.label,
            value: '',
            itemStyle: { color: m.kind === 'recovery' ? ok : m.kind === 'outage' ? crit : warn },
          })),
          label: { show: false },
          tooltip: { formatter: (p: { name: string }) => p.name },
        }
      : undefined
    const markLine = thresholds.length
      ? {
          silent: true,
          symbol: 'none',
          lineStyle: { color: warn, type: 'dashed', width: 1 },
          label: { color: text, formatter: (p: { name?: string }) => p.name ?? '', position: 'insideEndTop' as const, fontSize: 10 },
          data: thresholds.map((t) => ({ yAxis: t.value, name: t.label })),
        }
      : undefined
    c.setOption(
      {
        animation: false,
        grid: bare ? { left: 2, right: 2, top: 4, bottom: 2 } : { left: 8, right: 16, top: showLegend ? 30 : 12, bottom: zoom ? 54 : 22, containLabel: true },
        legend: showLegend ? { top: 0, left: 0, textStyle: { color: text }, icon: 'roundRect', itemWidth: 12, itemHeight: 4 } : { show: false },
        tooltip: {
          trigger: 'axis',
          backgroundColor: panel,
          borderColor: line,
          textStyle: { color: fg, fontSize: 12 },
          axisPointer: { type: 'line', lineStyle: { color: text } },
          valueFormatter: (v: unknown) => (v === null || v === undefined || Number.isNaN(v) ? '—' : yFormat(Number(v))),
        },
        xAxis: {
          type: 'time',
          min: start,
          max: end,
          axisLine: { show: !bare, lineStyle: { color: line } },
          axisLabel: { show: !bare, color: text, hideOverlap: true },
          axisTick: { show: !bare },
          splitLine: { show: false },
        },
        yAxis: {
          type: 'value',
          min: yMin,
          max: yMax,
          axisLabel: { show: !bare, color: text, formatter: (v: number) => yFormat(v) },
          splitLine: { show: !bare, lineStyle: { color: line, opacity: 0.6 } },
        },
        dataZoom: zoom
          ? [
              { type: 'inside', xAxisIndex: 0, filterMode: 'none' },
              { type: 'slider', xAxisIndex: 0, height: 22, bottom: 6, borderColor: line, textStyle: { color: text }, fillerColor: `${cssVar('--accent')}22`, dataBackground: { lineStyle: { color: text }, areaStyle: { color: `${text}22` } }, filterMode: 'none' },
            ]
          : [],
        toolbox: zoom
          ? { right: 6, top: 0, itemSize: 13, iconStyle: { borderColor: text }, feature: { dataZoom: { yAxisIndex: 'none', title: { zoom: 'Zoom to selection', back: 'Undo zoom' } }, restore: { title: 'Reset zoom' } } }
          : undefined,
        series: series.map((s, i) => {
          const color = resolve(s.color, i)
          return {
            name: s.name,
            type: s.type ?? 'line',
            data: s.data,
            stack: s.stack,
            step: s.step ? 'end' : undefined,
            showSymbol: s.data.length < 40,
            symbolSize: 6,
            connectNulls: false,
            barMaxWidth: 10,
            itemStyle: { color, borderRadius: s.type === 'bar' ? [3, 3, 0, 0] : undefined },
            lineStyle: { width: 2, color, type: s.dashed ? 'dashed' : 'solid' },
            areaStyle: s.area ? { color, opacity: 0.12 } : undefined,
            markArea: i === 0 ? markArea : undefined,
            markPoint: i === 0 ? markPoint : undefined,
            markLine: i === 0 ? markLine : undefined,
          }
        }),
      },
      { notMerge: true },
    )
  }, [series, theme, yFormat, yMax, yMin, bands, markers, thresholds, zoom, start, end, legend, bare])

  return <div ref={ref} style={{ height, width: '100%' }} />
}

/** Tiny line used inside stat rows (no axes, still has a tooltip). */
export function Sparkline({ data, color = '--s1', height = 36, format = (v: number) => String(v) }: { data: [number, number | null][]; color?: string; height?: number; format?: (v: number) => string }) {
  return <TimeChart series={[{ name: 'value', data, color, area: true }]} height={height} zoom={false} yFormat={format} legend={false} bare />
}

export const toPoints = <T,>(rows: T[], ts: (r: T) => string, v: (r: T) => number | null | undefined): [number, number | null][] =>
  rows.map((r) => [new Date(ts(r)).getTime(), v(r) ?? null])
