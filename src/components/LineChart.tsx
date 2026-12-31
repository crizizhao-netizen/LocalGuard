import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';

export interface ChartSeries {
  name: string;
  data: number[];
  color: string;
  area?: boolean;
}

interface Props {
  labels: string[];
  series: ChartSeries[];
  dark: boolean;
  valueFormatter?: (v: number) => string;
  height?: number;
}

export function LineChart({ labels, series, dark, valueFormatter, height = 220 }: Props) {
  const el = useRef<HTMLDivElement | null>(null);
  const chart = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    if (!el.current) return;
    chart.current = echarts.init(el.current, undefined, { renderer: 'canvas' });
    const ro = new ResizeObserver(() => chart.current?.resize());
    ro.observe(el.current);
    return () => {
      ro.disconnect();
      chart.current?.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    const c = chart.current;
    if (!c) return;
    const text = dark ? '#94a3b8' : '#64748b';
    const split = dark ? 'rgba(148,163,184,0.12)' : 'rgba(100,116,139,0.14)';
    c.setOption(
      {
        animation: false,
        backgroundColor: 'transparent',
        grid: { left: 56, right: 16, top: 28, bottom: 28 },
        tooltip: {
          trigger: 'axis',
          backgroundColor: dark ? '#1e293b' : '#ffffff',
          borderColor: dark ? '#334155' : '#e2e8f0',
          textStyle: { color: dark ? '#e2e8f0' : '#0f172a', fontSize: 12 },
          valueFormatter: valueFormatter ? (v: unknown) => valueFormatter(Number(v)) : undefined,
        },
        legend: {
          top: 0,
          right: 0,
          textStyle: { color: text, fontSize: 11 },
          itemWidth: 12,
          itemHeight: 3,
        },
        xAxis: {
          type: 'category',
          data: labels,
          boundaryGap: false,
          axisLine: { lineStyle: { color: split } },
          axisTick: { show: false },
          axisLabel: { color: text, fontSize: 11, hideOverlap: true },
        },
        yAxis: {
          type: 'value',
          min: 0,
          splitLine: { lineStyle: { color: split, type: 'dashed' } },
          axisLabel: {
            color: text,
            fontSize: 11,
            formatter: valueFormatter ? (v: number) => valueFormatter(v) : '{value}',
          },
        },
        series: series.map((s) => ({
          name: s.name,
          type: 'line',
          smooth: false,
          showSymbol: false,
          lineStyle: { width: 1.6, color: s.color },
          itemStyle: { color: s.color },
          areaStyle: s.area
            ? { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                { offset: 0, color: s.color + '33' },
                { offset: 1, color: s.color + '00' },
              ]) }
            : undefined,
          data: s.data,
        })),
      },
      { notMerge: true },
    );
  }, [labels, series, dark, valueFormatter]);

  return <div ref={el} style={{ width: '100%', height }} />;
}
