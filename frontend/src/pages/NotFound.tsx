import { Link } from "react-router-dom";

export default function NotFound() {
  return (
    <div className="grid min-h-[60vh] place-items-center text-center">
      <div>
        <p className="font-mono text-5xl font-bold text-accent">404</p>
        <h1 className="mt-3 text-xl font-semibold">Page not found</h1>
        <p className="mt-1 text-sm text-muted">The page you requested does not exist.</p>
        <Link to="/" className="btn-primary mt-5 inline-flex">
          Back to overview
        </Link>
      </div>
    </div>
  );
}
