import React from 'react';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || 'An unexpected error occurred.' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-[#F7FBFC] dark:bg-[#0B1720] p-6">
          <div className="max-w-lg w-full bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-4 shadow-sm">
            <h1 className="font-display text-xl font-bold text-[#172F3A] dark:text-[#EAF6F7]">
              Something went wrong
            </h1>
            <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] break-words font-mono">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="sn-btn-primary px-4 py-2.5 text-sm font-bold rounded-xl cursor-pointer"
            >
              Reload application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
