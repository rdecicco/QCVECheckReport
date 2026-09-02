/*!
   QCVECheckReport project

   @file: dialogoptions.cpp

   @author: Raffaele de Cicco <decicco.raffaele@gmail.com>

   @abstract:
   This tool is able to create a report to analyze CVE of a yocto build image using CVECheck json report and
   NVD CVE DB of NIST created by the same tool retriving information by https://www.nist.gov/

   @copyright: Copyright 2024 Raffaele de Cicco <decicco.raffaele@gmail.com>

   @legalese:
   Licensed under the General Public License, Version 3.0 (the "License");
   you may not use this file except in compliance with the License.
   See file gnu-gpl-v3.0.md or obtain a copy of the License at

       https://www.gnu.org/licenses/gpl-3.0.html

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
 */

#include "dialogoptions.h"
#include "ui_dialogoptions.h"
#include "optionsmanager.h"

#include <QFileDialog>
#include <QMessageBox>

DialogOptions::DialogOptions(QWidget *parent, const OptionsParameters &parameters)
    : QDialog(parent)
    , ui(new Ui::DialogOptions)
{
    ui->setupUi(this);
    optionsManager.loadOptions();
    m_parameters = optionsManager.getOptionsParameters();
    ui->lineEditNVDLinkRoot->setText(m_parameters.nvdRootURL);
    ui->lineEditCVELinkRoot->setText(m_parameters.cveRootURL);
}

DialogOptions::~DialogOptions()
{
    delete ui;
}

void DialogOptions::accept()
{
    m_parameters.nvdRootURL = ui->lineEditNVDLinkRoot->text();
    m_parameters.cveRootURL = ui->lineEditCVELinkRoot->text();
    optionsManager.setOptionsParameters(m_parameters);
    optionsManager.saveOptions();
    done(DialogCode::Accepted);
    close();
}