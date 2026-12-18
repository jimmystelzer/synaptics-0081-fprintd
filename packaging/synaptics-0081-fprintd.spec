# Local package for layering with rpm-ostree. It contains data extracted from
# Lenovo's Windows fingerprint driver (blobs_*.py, enclave_0c6d.py): build it for
# your own machine and do not redistribute the resulting RPM.

# code lives outside site-packages, so it does not depend on the Python version;
# skip bytecode, which would be tied to one Python version
%global __brp_python_bytecompile %{nil}
%global libdir %{_prefix}/lib/synaptics-0081-fprintd

Name:           synaptics-0081-fprintd
Version:        0.2.0
Release:        2%{?dist}
Summary:        fprintd replacement for the Synaptics 06cb:0081 fingerprint reader
License:        MIT AND LicenseRef-Proprietary-Firmware
BuildArch:      noarch

Source0:        synaptics_0081_core.py
Source1:        synaptics_0081_fprintd.py
Source2:        synaptics_0081_setup.py
Source3:        blobs_81.py
Source4:        blobs_0c6d.py
Source5:        enclave_0c6d.py
Source6:        50-synaptics-0081.conf
Source7:        synaptics-0081-setup
Source8:        LICENSE
Source9:        README.md

BuildRequires:  systemd-rpm-macros

# fprintd provides the D-Bus activation file, the D-Bus policy and pam_fprintd;
# this package only replaces the daemon that runs behind them
Requires:       fprintd
Requires:       python3
Requires:       python3-gobject-base
Requires:       python3-numpy
Requires:       python3-opencv
Requires:       python3-pyusb
Requires:       python3-cryptography

%description
fprintd-compatible D-Bus daemon for the Synaptics 06cb:0081 USB fingerprint reader
(sensor types 0x0c6d and 0x00b5, e.g. Lenovo Yoga 520/530-14IKB). A drop-in for
fprintd.service starts it in place of /usr/libexec/fprintd, so pam_fprintd, GDM,
the lock screen and the fprintd-* tools use it. Run "synaptics-0081-setup" once
to pair and calibrate the sensor.

%prep
cp -p %{SOURCE0} %{SOURCE1} %{SOURCE2} %{SOURCE3} %{SOURCE4} %{SOURCE5} \
      %{SOURCE6} %{SOURCE7} %{SOURCE8} %{SOURCE9} .
# the setup tool pauses and restarts the daemon; here that is fprintd.service
sed -i 's/synaptics-0081-fprintd\.service/fprintd.service/g' synaptics_0081_setup.py

%build

%install
install -d %{buildroot}%{libdir}
install -pm 644 synaptics_0081_core.py synaptics_0081_fprintd.py synaptics_0081_setup.py \
                blobs_81.py blobs_0c6d.py enclave_0c6d.py %{buildroot}%{libdir}/
install -Dpm 644 50-synaptics-0081.conf %{buildroot}%{_unitdir}/fprintd.service.d/50-synaptics-0081.conf
install -Dpm 755 synaptics-0081-setup %{buildroot}%{_bindir}/synaptics-0081-setup

%post
%systemd_post fprintd.service

%postun
# restart fprintd so it switches to (or back from) this daemon
%systemd_postun_with_restart fprintd.service

%files
%license LICENSE
%doc README.md
%{libdir}/
%{_unitdir}/fprintd.service.d/50-synaptics-0081.conf
%{_bindir}/synaptics-0081-setup

%changelog
* Fri Dec 18 2026 synaptics-0081-fprintd local build - 0.2.0-2
- Wait for the sensor to re-enumerate between scans, so a retry after a
  missed scan no longer fails with "No such device"

* Fri Dec 18 2026 synaptics-0081-fprintd local build - 0.2.0-1
- Package for rpm-ostree layering; sensor type 0x0c6d support
