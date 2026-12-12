import React from "react";
import { Info, Settings, User } from "lucide-react";
import SEOHead from "../components/SEOHead";
import ContributorOptInToggle from "../components/ContributorOptInToggle";
import "./SettingsPage.scss";

/** Account details and the community contributor opt-in. */
export default function SettingsPage() {
  return (
    <>
      <SEOHead title="Settings" description="Account and scanner settings." pathname="/settings" noindex />
      <div className="page-container settings-page">
        <div className="page-header">
          <h1 className="page-title">
            <Settings />
            Settings
          </h1>
          <p className="page-subtitle">Your account and community preferences</p>
        </div>

        <div className="beta-notice">
          <Info />
          <div>
            <h3>Beta Launch</h3>
            <p>
              ExtensionShield is currently in beta. Some features may be limited or subject to change.
              We appreciate your feedback as we continue to improve the platform.
            </p>
          </div>
        </div>

        <div className="settings-card">
          <div className="settings-card-header">
            <h2>
              <Settings />
              Preferences
            </h2>
          </div>

          <div>
            <div className="settings-section">
              <div className="section-header">
                <User />
                <div>
                  <div className="section-title">Account</div>
                  <p className="section-description">Your account status and plan.</p>
                  <div className="account-info">
                    <div className="account-row">
                      <span className="label">Account Status</span>
                      <span className="value active">Active</span>
                    </div>
                    <div className="account-row">
                      <span className="label">Plan</span>
                      <span className="value">Free (Beta)</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <ContributorOptInToggle />
          </div>
        </div>
      </div>
    </>
  );
}
