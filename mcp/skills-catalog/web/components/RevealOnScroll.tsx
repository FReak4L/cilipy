"use client";

import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import { delay as delayStyle } from "@/lib/anim";

const emptySubscribe = () => () => {};
const getNoObserverClient = () => typeof IntersectionObserver === "undefined";
const getNoObserverServer = () => false;

interface RevealOnScrollProps {
  children: ReactNode;
  className?: string;
  delay?: number;
}

/**
 * Adds `data-visible` once the element scrolls into view; the transition
 * itself lives in globals.css and only applies under `.js`, so content is
 * visible when JS is unavailable rather than stuck at opacity 0.
 */
export default function RevealOnScroll({
  children,
  className = "",
  delay = 0,
}: RevealOnScrollProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [revealed, setRevealed] = useState(false);
  const noObserver = useSyncExternalStore(
    emptySubscribe,
    getNoObserverClient,
    getNoObserverServer
  );
  const visible = revealed || noObserver;

  useEffect(() => {
    if (noObserver || typeof IntersectionObserver === "undefined") return;
    const el = ref.current;
    if (!el) return;

    const io = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setRevealed(true);
          io.disconnect();
        }
      },
      { rootMargin: "0px 0px -80px 0px" }
    );

    io.observe(el);
    return () => io.disconnect();
  }, [noObserver]);

  return (
    <div
      ref={ref}
      className={`reveal ${className}`}
      data-visible={visible ? "true" : undefined}
      style={delay ? delayStyle(delay) : undefined}
    >
      {children}
    </div>
  );
}
